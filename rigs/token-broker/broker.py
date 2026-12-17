#!/usr/bin/env python3
"""token-broker: make one HTTP request as a named identity and print the request and
the response verbatim, then optionally run the same request as a second identity and
print the differential.

The credential is read from a file and is never printed. Every place a credential would
appear in the output is replaced with a redaction marker that keeps its length, so a
reader can see that a token was sent without seeing which one.

Usage
  broker.py --cred A.key --method GET --url https://example/api/thing
  broker.py --cred A.key --diff B.key --method GET --url https://example/api/thing
  broker.py --cred A.key --method POST --url ... --data '{"a":1}' --header 'Content-Type: application/json'
  broker.py --cred A.key --auth 'Bearer {token}' ...      # default; {token} is substituted
  broker.py --cred A.key --auth-header 'X-Api-Key' --auth '{token}'

Exit codes: 0 both identities behaved as labelled, 1 usage or transport error,
2 the differential did not discriminate (both identities got the same outcome).
"""

import argparse
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

PACING_SECONDS = 2.0


def read_credential(path):
    if not os.path.isfile(path):
        sys.exit(f"credential file not found: {path}")
    mode = os.stat(path).st_mode & 0o777
    if mode & 0o077:
        print(f"warning: {path} is mode {oct(mode)}; a credential file should be 0600", file=sys.stderr)
    with open(path, "r", encoding="utf-8") as fh:
        value = fh.read().strip()
    if not value:
        sys.exit(f"credential file is empty: {path}")
    return value


def redact(text, secret):
    if not secret:
        return text
    return text.replace(secret, f"[redacted:{len(secret)}]")


def one_request(method, url, headers, body, timeout, insecure):
    ctx = None
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, data=body, method=method.upper())
    for key, value in headers.items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()
    except urllib.error.URLError as exc:
        return None, {}, f"transport error: {exc.reason}".encode()


def render(label, method, url, headers, body, secret, status, resp_headers, resp_body, timeout_note=""):
    print(f"=== IDENTITY {label} ===")
    print("REQUEST")
    print(f"  {method.upper()} {redact(url, secret)}")
    for key, value in headers.items():
        print(f"  {key}: {redact(str(value), secret)}")
    if body:
        print(f"  body ({len(body)} bytes):")
        print("    " + redact(body.decode("utf-8", "replace"), secret).replace("\n", "\n    "))
    else:
        print("  body: (none)")
    print("RESPONSE")
    if status is None:
        print(f"  {resp_body.decode('utf-8', 'replace')}")
        print()
        return
    print(f"  status {status} ({len(resp_body)} bytes){timeout_note}")
    interesting = ("content-type", "www-authenticate", "x-request-id", "server", "date", "retry-after")
    for key, value in resp_headers.items():
        if key.lower() in interesting:
            print(f"  {key}: {value}")
    text = resp_body.decode("utf-8", "replace")
    print("  body:")
    for line in text.splitlines()[:40] or [""]:
        print("    " + redact(line, secret))
    if len(text.splitlines()) > 40:
        print(f"    ... ({len(text.splitlines()) - 40} more lines)")
    print()


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--cred", required=True, help="file holding the first identity's credential")
    ap.add_argument("--diff", help="file holding a second identity's credential; runs the same request as both")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--url", required=True)
    ap.add_argument("--data", default="")
    ap.add_argument("--header", action="append", default=[], help="repeatable 'Name: value'")
    ap.add_argument("--auth", default="Bearer {token}", help="Authorization value template; {token} is substituted")
    ap.add_argument("--auth-header", default="Authorization")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (lab targets only)")
    ap.add_argument("--expect", default="", help="expected outcome pair, e.g. '200,403' to assert the differential")
    ap.add_argument("--compare", choices=["status", "body"], default="status", help="what counts as a difference (default status)")
    args = ap.parse_args()

    secret_a = read_credential(args.cred)
    secret_b = read_credential(args.diff) if args.diff else None

    def run(secret, label):
        headers = {}
        for raw in args.header:
            if ":" not in raw:
                sys.exit(f"header must be 'Name: value': {raw}")
            name, value = raw.split(":", 1)
            headers[name.strip()] = value.strip()
        headers[args.auth_header] = args.auth.format(token=secret)
        body = args.data.encode() if args.data else None
        status, resp_headers, resp_body = one_request(args.method, args.url, headers, body, args.timeout, args.insecure)
        render(label, args.method, args.url, headers, body, secret, status, resp_headers, resp_body)
        return status, resp_body

    status_a, body_a = run(secret_a, "A")

    if not secret_b:
        return 0 if status_a is not None else 1

    time.sleep(PACING_SECONDS)
    status_b, body_b = run(secret_b, "B")

    print("=== DIFFERENTIAL ===")
    print(f"  A: status {status_a}, {len(body_a)} bytes")
    print(f"  B: status {status_b}, {len(body_b)} bytes")
    if status_a != status_b:
        print("  verdict: DIFFERS ON STATUS - the same request produced different outcomes for the two identities")
    elif body_a != body_b:
        print("  verdict: SAME STATUS, DIFFERENT BODY - not a discriminator on status.")
        print("           bodies can differ for a harmless reason such as an identity echo; read them first")
        if args.compare != "body":
            return 2
        print("  verdict (compare=body): treated as a discriminator on body content")
    else:
        print("  verdict: NO DIFFERENCE - the rig did not discriminate, which is a result, not a pass")
        return 2

    if args.expect:
        want = [part.strip() for part in args.expect.split(",") if part.strip()]
        if len(want) != 2:
            sys.exit(f"--expect needs two values, got {args.expect!r}")
        ok = str(status_a) == want[0] and str(status_b) == want[1]
        print(f"  expected {want[0]} then {want[1]}: {'as expected' if ok else 'NOT as expected'}")
        if not ok:
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
