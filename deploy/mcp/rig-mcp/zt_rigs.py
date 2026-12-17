#!/usr/bin/env python3
"""zt_rigs - proof rigs. One per proof type, not one per class.

A class is a row in the attack table. A rig is the thing that decides whether a
candidate in that row is real. There are eight of them, because there are eight
ways a vulnerability can be made to show itself:

    browser         a real browser executes the payload (XSS)
    two_sessions    the same request under two identities, one of which must be refused
    callback_host   a listener on this machine records the server's own request (SSRF)
    diff_response   a response that differs from a measured baseline by a fixed delta (SQLi)
    redirect_chain  the Location header leaves the origin (open redirect)
    file_marker     the response carries content that only exists outside the allowed root
    state_change    a forbidden action lands, read back through the app's own read endpoint
    sequence        a claim only a second use can show: prepare, capture, replay

Three statuses, and they are not interchangeable:

    PROVEN          the proof ran, and it establishes the claim. Confidence "confirmed".
                    Only a rig may set this end; nothing upstream of a rig can.
    NOT-PROVEN      the proof ran, and it refutes the claim. Confidence "false-positive":
                    the candidate was claimed vulnerable and the rig could not make it hold.
    NOT-MEASURED    the proof could not run at all - no browser on this machine, no second
                    account, the lab did not answer, the listener would not bind.
                    Confidence is null. This is never a pass, and the runner counts it as
                    neither found nor refuted.

The third one is the defect this estate spent 2026-12-16 removing from stage_io: a stage
that could not run reading as a stage that ran clean. A rig that cannot measure says so,
in the receipt, with the reason.

Every rig writes artefacts a person can open: a screenshot, two response bodies, a listener
log, a location chain, a before/after pair. A verdict with no artefact is not a verdict.

Nothing here sends a request to a third party. Every candidate passes the scope gate before
a rig touches it, and the gate is the caller's job (zt_hunt_rig.py): a rig never widens it.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROVEN = "PROVEN"
NOT_PROVEN = "NOT-PROVEN"
NOT_MEASURED = "NOT-MEASURED"
# BLOCKED is a fourth outcome and it is not a miss. A 403 or a 429 from an edge means the request never reached the code
# that would have to be wrong, so the class was not tested. Recording that as NOT-PROVEN would say the row was tested and
# found clean, which is a false statement about the target - the defect this outcome exists to remove.
BLOCKED = "BLOCKED"

CONFIDENCE = {PROVEN: "confirmed", NOT_PROVEN: "false-positive", NOT_MEASURED: None, BLOCKED: None}

# What an edge says when it refuses on its own terms rather than on the application's. A 401 or a login redirect is a
# different thing (blocked_by_auth): that is the app asking for a session, and it is NOT-MEASURED.
EDGE_CODES = (403, 406, 429, 451)


def blocked_by_edge(res):
    """(code, reason) when an edge refused the request, or (None, "") when it did not."""
    if getattr(res, "status", None) in EDGE_CODES:
        said = ""
        for header in ("X-Blocked", "X-Waf-Block", "Server", "X-Cdn"):
            value = (getattr(res, "headers", {}) or {}).get(header) if hasattr(res, "headers") else None
            if value:
                said = "%s: %s" % (header, value)
                break
        return res.status, said
    return None, ""


class Unmeasured(Exception):
    """The proof could not be run. Carries the reason, which goes in the receipt."""


class Verdict:
    def __init__(self, status, reason, artefacts=None, measurements=None):
        if status not in CONFIDENCE:
            raise ValueError("unknown status %r" % (status,))
        self.status = status
        self.reason = reason
        self.artefacts = list(artefacts or [])
        self.measurements = dict(measurements or {})

    @property
    def confidence(self):
        return CONFIDENCE[self.status]

    def as_dict(self):
        return {
            "status": self.status,
            "confidence": self.confidence,
            "reason": self.reason,
            "artefacts": self.artefacts,
            "measurements": self.measurements,
        }


class Response:
    def __init__(self, status, headers, body, url, elapsed_ms):
        self.status = status
        self.headers = {k.lower(): v for k, v in headers}
        self.body = body
        self.url = url
        self.elapsed_ms = round(elapsed_ms, 1)

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")

    @property
    def content_type(self):
        return (self.headers.get("content-type") or "").split(";")[0].strip().lower()

    @property
    def location(self):
        return self.headers.get("location") or ""

    def json(self):
        try:
            return json.loads(self.text)
        except Exception:
            return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http(run, method, path, json_body=None, form=None, body=None, headers=None,
         cookie=None, timeout=None):
    """One request, redirects not followed (a redirect is an answer, not a detour)."""
    url = path if path.startswith("http://") or path.startswith("https://") else run.base_url + path
    data = body
    hdrs = {"User-Agent": "zt-rig/1", "x-lab-build": run.build}
    if json_body is not None:
        data = json.dumps(json_body).encode()
        hdrs["Content-Type"] = "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    if cookie:
        hdrs["Cookie"] = cookie
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener(_NoRedirect)
    started = time.time()
    try:
        with opener.open(req, timeout=timeout or run.timeout) as r:
            return Response(r.status, r.getheaders(), r.read(), url, (time.time() - started) * 1000)
    except urllib.error.HTTPError as e:
        return Response(e.code, list(e.headers.items()), e.read(), url, (time.time() - started) * 1000)


class Run:
    """What a rig is given: where the lab is, which build answers, where artefacts go."""

    def __init__(self, base_url, build, artefact_root, nonce, timeout=15.0, proven=None):
        self.base_url = base_url.rstrip("/")
        self.build = build
        self.artefact_root = artefact_root
        self.nonce = nonce
        self.timeout = timeout
        # Rows this run has proved so far. A chain over an unproven primitive is not a chain.
        self.proven = set(proven or ())

    def path(self, candidate_id, name):
        d = os.path.join(self.artefact_root, candidate_id)
        os.makedirs(d, exist_ok=True)
        return os.path.join(d, name)

    def save(self, candidate_id, name, data):
        if isinstance(data, bytes):
            raw = data
        else:
            raw = str(data).encode("utf-8")
        full = self.path(candidate_id, name)
        with open(full, "wb") as fh:
            fh.write(raw)
        return os.path.relpath(full, self.artefact_root)


# ---------------------------------------------------------------- predicates

def _json_get(doc, path):
    cur = doc
    for part in str(path).split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def predicate(text, pred):
    """True when the response shows the state the predicate names.

    Predicates are data, never code: the table says what counts as proof, and the
    rig only reads it. A predicate that cannot be evaluated is False, which lands
    as NOT-PROVEN - a claim that could not be shown, not a claim that passed.
    """
    if not pred:
        return False
    if "body_contains" in pred:
        return str(pred["body_contains"]) in text
    if "json_any" in pred:
        spec = pred["json_any"]
        doc = _json_get(json.loads(text), spec["path"]) if _is_json(text) else None
        if not isinstance(doc, list):
            return False
        field, want = spec.get("field"), spec.get("eq")
        for item in doc:
            got = _json_get(item, field) if field else item
            if got == want:
                return True
        return False
    if not _is_json(text):
        return False
    doc = json.loads(text)
    value = _json_get(doc, pred["json"]) if "json" in pred else doc
    if "eq" in pred:
        return value == pred["eq"]
    if "ne" in pred:
        return value != pred["ne"]
    if "lt" in pred:
        return isinstance(value, (int, float)) and value < pred["lt"]
    if "gt" in pred:
        return isinstance(value, (int, float)) and value > pred["gt"]
    if "in" in pred:
        return value in pred["in"]
    if "truthy" in pred:
        return bool(value) is bool(pred["truthy"])
    if "absent" in pred:
        return (value is None) is bool(pred["absent"])
    return False


def _is_json(text):
    t = text.lstrip()
    return t.startswith("{") or t.startswith("[")


# ---------------------------------------------------------------- identities

def _cookie_value(res, name="sid"):
    raw = res.headers.get("set-cookie") or ""
    for piece in raw.split(";"):
        piece = piece.strip()
        if piece.startswith(name + "="):
            return piece[len(name) + 1:]
    return None


def _sid_from(res):
    return _cookie_value(res, "sid")


def _outbox_code(run, cookie):
    ob = http(run, "GET", "/lab/outbox", cookie=cookie)
    codes = re.findall(r"Code:\s*(\d{6})", ob.text)
    return codes[0] if codes else None


def login_cookie(run, email, password, complete_mfa=True, cookie_name="sid", login_path="/login"):
    """A session cookie for one seeded account. Raises Unmeasured if there is none.

    Alice has MFA on, so a session that still owes its second factor is not an
    identity yet. The code is read from the lab's fake inbox, which is the stand-in
    for the user's mailbox; the lab has no mail account and nothing leaves the box.
    """
    res = http(run, "POST", login_path, form={"email": email, "password": password})
    value = _cookie_value(res, cookie_name)
    if not value:
        raise Unmeasured("no %s cookie from %s: login answered %d"
                         % (cookie_name, login_path, res.status))
    cookie = "%s=%s" % (cookie_name, value)
    if complete_mfa and res.location.rstrip("/").endswith("/mfa"):
        code = _outbox_code(run, cookie)
        if not code:
            raise Unmeasured("no second-factor code in the lab outbox for %s" % email)
        http(run, "POST", "/mfa", form={"code": code}, cookie=cookie)
    return cookie


def _b64url(obj):
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _identity(run, name, spec):
    """(cookie, headers) for a named identity in the candidate."""
    if not spec:
        return None, {}
    kind = spec.get("kind", "login")
    if kind == "login":
        return login_cookie(run, spec["email"], spec["password"],
                            complete_mfa=spec.get("complete_mfa", True),
                            cookie_name=spec.get("cookie_name", "sid"),
                            login_path=spec.get("login_path", "/login")), {}
    if kind == "pending_login":
        return login_cookie(run, spec["email"], spec["password"], complete_mfa=False,
                            cookie_name=spec.get("cookie_name", "sid"),
                            login_path=spec.get("login_path", "/login")), {}
    if kind == "bearer":
        token = spec.get("token")
        if not token:
            header = {"alg": spec.get("alg", "none"), "typ": "JWT"}
            token = _b64url(header) + "." + _b64url(spec["payload"]) + "."
        return None, {"Authorization": "Bearer " + token}
    if kind == "token_login":
        res = http(run, "POST", "/api/token", json_body={"email": spec["email"], "password": spec["password"]})
        doc = res.json() or {}
        if not doc.get("token"):
            raise Unmeasured("no token issued for %s" % spec["email"])
        return None, {"Authorization": "Bearer " + doc["token"]}
    raise Unmeasured("unknown identity kind %r" % kind)


def blocked_by_auth(res):
    """True when the app sent the request to a login page instead of the sink.

    A 401, or a redirect to a login path, is not a refutation: the request never reached
    the code that would have to be wrong. A rig that treats it as NOT-PROVEN is claiming
    a bug is absent when it only proved it could not get in - the same defect class as a
    stage that cannot run reading as a stage that ran clean.
    """
    if res.status == 401:
        return True
    if 300 <= res.status < 400 and "login" in (res.location or "").lower():
        return True
    return False


def _request(run, req, cookie, headers):
    return http(run, req.get("method", "GET"), req["path"],
                json_body=req.get("json_body"), form=req.get("form"),
                headers=dict(headers, **(req.get("headers") or {})), cookie=cookie)


# ---------------------------------------------------------------- rigs

def prove_browser(cand, run):
    """A real browser loads the page and the payload runs, or it does not.

    The payload writes a per-run nonce into the DOM. The proof is that attribute in
    the dumped DOM plus a screenshot of the same load: execution, not a reflected
    string. A page the origin does not serve as text/html cannot run in a browser at
    all, and that is a measured refutation, not an unmeasured one.
    """
    chrome = _chrome()
    payload = cand["payload"].replace("{{NONCE}}", run.nonce)
    render_path = (cand["render_path"]
                   .replace("{{NONCE}}", run.nonce)
                   .replace("{{PAYLOAD_URLENC}}", urllib.parse.quote(payload, safe="")))
    artefacts = [run.save(cand["id"], "payload.txt", payload)]
    setup = cand.get("setup")
    setup_status = None
    if setup:
        res = _run_setup(cand, run, setup, payload)
        setup_status = res.status
        artefacts.append(run.save(cand["id"], "setup-response.json",
                                  json.dumps({"status": res.status, "body": res.text[:4000]}, indent=2)))
        if res.status >= 400:
            return Verdict(NOT_PROVEN, "the payload was never stored: setup answered %d" % res.status, artefacts)

    page = http(run, "GET", render_path)
    artefacts.append(run.save(cand["id"], "render-response.txt", page.text[:20000]))
    if blocked_by_auth(page):
        return Verdict(NOT_MEASURED, "the page carrying the payload was answered with %d %s, so the "
                                     "payload was never rendered" % (page.status, page.location or ""),
                       artefacts)
    if page.status != 200:
        return Verdict(NOT_PROVEN, "the page that would carry the payload answers %d" % page.status, artefacts)
    if page.content_type != "text/html":
        return Verdict(NOT_PROVEN,
                       "the origin serves it as %s, so no browser will run it as a page" % page.content_type,
                       artefacts)
    if not chrome:
        return Verdict(NOT_MEASURED, "no chrome binary on this machine; a browser is the proof", artefacts)

    profile = run.path(cand["id"], "chrome-profile-" + run.build)
    os.makedirs(profile, exist_ok=True)
    shot = run.path(cand["id"], "execution.png")
    cmd = [chrome, "--headless=new", "--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage",
           "--no-first-run", "--no-default-browser-check", "--disable-extensions",
           "--user-data-dir=" + profile, "--window-size=1280,900",
           "--virtual-time-budget=5000", "--screenshot=" + shot, "--dump-dom",
           run.base_url + render_path]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=120)
    except Exception as exc:  # noqa: BLE001 - any failure to launch is unmeasured
        return Verdict(NOT_MEASURED, "the browser did not run: %s" % exc, artefacts)
    dom = proc.stdout.decode("utf-8", "replace")
    if not dom.strip():
        return Verdict(NOT_MEASURED, "the browser produced no DOM (exit %d): %s"
                       % (proc.returncode, proc.stderr.decode("utf-8", "replace")[:300]), artefacts)
    artefacts.append(run.save(cand["id"], "dom.html", dom))
    if os.path.exists(shot) and os.path.getsize(shot) > 0:
        artefacts.append(os.path.relpath(shot, run.artefact_root))

    marker = 'data-xss-fired="%s"' % run.nonce
    measurements = {"dom_bytes": len(dom), "marker": marker, "browser": chrome,
                    "nonce_in_response": run.nonce in page.text, "nonce_in_dom": run.nonce in dom}
    if marker in dom:
        return Verdict(PROVEN, "the payload ran in a real browser: the nonce is in the DOM", artefacts, measurements)
    if run.nonce not in dom and run.nonce not in page.text:
        # The setup answered 2xx and the payload is nowhere: not in the served page and not in the rendered DOM. That is
        # a store that did not store, not a sanitiser that worked, and the two must not share a verdict - an empty
        # result is not a clean one.
        return Verdict(NOT_MEASURED, "the payload was never stored: the setup answered %s and neither the page nor the "
                                     "DOM carries it, so nothing was rendered" % (setup_status or "no setup"),
                       artefacts, measurements)
    return Verdict(NOT_PROVEN, "the page loaded and the payload did not run", artefacts, measurements)


def _run_setup(cand, run, setup, payload):
    kind = setup["kind"]
    if kind == "post_json":
        body = {k: (v.replace("{{PAYLOAD}}", payload) if isinstance(v, str) else v)
                for k, v in setup["body"].items()}
        return http(run, "POST", setup["path"], json_body=body)
    if kind == "upload":
        boundary = "----ztrig" + run.nonce
        filename = setup["filename"].replace("{{NONCE}}", run.nonce)
        head = ('--%s\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\n'
                "Content-Type: %s\r\n\r\n" % (boundary, filename,
                                              setup.get("content_type", "text/html")))
        data = head.encode() + payload.encode() + ("\r\n--%s--\r\n" % boundary).encode()
        return http(run, "POST", setup["path"], body=data,
                    headers={"Content-Type": "multipart/form-data; boundary=" + boundary})
    raise Unmeasured("unknown setup kind %r" % kind)


CHROMES = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"]


def _chrome():
    # A test switch, and only that: with ZT_NO_BROWSER=1 the browser rig must report
    # NOT-MEASURED rather than quietly proving nothing. The score has to move when a
    # capability is missing, or the number means nothing.
    if os.environ.get("ZT_NO_BROWSER") == "1":
        return None
    for name in CHROMES:
        found = shutil.which(name)
        if found:
            return found
    for path in ("/usr/bin/google-chrome", "/usr/bin/chromium", "/opt/google/chrome/chrome"):
        if os.path.exists(path):
            return path
    return None


def prove_two_sessions(cand, run):
    """The same request under two identities: one is allowed, the other must be refused.

    The control is the request that has to work, on the caller's own object, so a
    refusal on the attack cannot be explained by a broken session or a dead route.
    The attack is the same request aimed at what the identity does not own. PROVEN
    only when the control succeeded, the attack succeeded, and the attack body shows
    the state the predicate names.
    """
    control = cand["control"]
    attack = cand["attack"]
    identities = cand.get("identities") or {}
    artefacts = []
    control_state = {}
    attack_state = {}

    try:
        c_cookie, c_headers = _identity(run, control.get("identity"), identities.get(control.get("identity")))
        a_cookie, a_headers = _identity(run, attack.get("identity"), identities.get(attack.get("identity")))
    except Unmeasured as exc:
        return Verdict(NOT_MEASURED, str(exc), artefacts)

    # The state the attack is about to change, read BEFORE it changes it, through the app's own read. Without this a
    # state-changing attack that answers 2xx and changes nothing reads as a finding - the status code is not the state.
    method = (attack.get("method") or "GET").upper()
    read_back = cand.get("read_back")
    before_held = None
    if read_back:
        rb_name = read_back.get("identity") or control.get("identity")
        try:
            rb_cookie, rb_headers = _identity(run, rb_name, identities.get(rb_name))
        except Unmeasured as exc:
            return Verdict(NOT_MEASURED, str(exc), artefacts)
        before = http(run, read_back.get("method", "GET"), read_back["path"],
                      cookie=rb_cookie, headers=rb_headers)
        artefacts.append(run.save(cand["id"], "read-before.txt",
                                  "%s -> %d\n\n%s" % (read_back["path"], before.status, before.text[:6000])))
        before_held = predicate(before.text, cand.get("prove"))
    elif cand.get("changes_state", method not in ("GET", "HEAD")):
        # A read posted as a POST (a GraphQL query, a search) says so with changes_state: false, and that declaration is
        # visible in the table. The default is strict: a POST changes state until the row says otherwise.
        return Verdict(NOT_MEASURED,
                       "the attack changes state (%s) and the candidate names no read_back endpoint, so a 2xx cannot "
                       "be told from a change: an action that answers 2xx is not a state" % method, artefacts)

    c_res = _request(run, control, c_cookie, c_headers)
    a_res = _request(run, attack, a_cookie, a_headers)
    artefacts.append(run.save(cand["id"], "control-response.txt",
                              "%s %s -> %d\n\n%s" % (control.get("method", "GET"), control["path"],
                                                     c_res.status, c_res.text[:6000])))
    artefacts.append(run.save(cand["id"], "attack-response.txt",
                              "%s %s -> %d\n\n%s" % (attack.get("method", "GET"), attack["path"],
                                                     a_res.status, a_res.text[:6000])))
    control_state = {"status": c_res.status, "identity": control.get("identity")}
    attack_state = {"status": a_res.status, "identity": attack.get("identity")}

    control_ok = 200 <= c_res.status < 300
    attack_ok = 200 <= a_res.status < 300
    shown_in_attack = predicate(a_res.text, cand.get("prove"))
    observed = a_res.text
    if read_back:
        # What the app says it holds afterwards, through the same read the pre-step used - not the attack's own answer
        # about itself.
        rb = http(run, read_back.get("method", "GET"), read_back["path"], cookie=rb_cookie, headers=rb_headers)
        observed = rb.text
        artefacts.append(run.save(cand["id"], "read-back.txt",
                                  "%s -> %d\n\n%s" % (read_back["path"], rb.status, observed[:6000])))
    shown = predicate(observed, cand.get("prove"))
    measurements = {"control": control_state, "attack": attack_state, "predicate_held": shown,
                    "predicate_in_attack": shown_in_attack, "state_before_held": before_held}

    if shown and before_held:
        return Verdict(NOT_PROVEN, "the state the predicate names was already true before the attack, so the attack "
                                   "changed nothing and there is no finding", artefacts, measurements)
    if control_ok and attack_ok and shown:
        return Verdict(PROVEN, "the identity the request was not for received the state the predicate names",
                       artefacts, measurements)
    if blocked_by_auth(c_res):
        return Verdict(NOT_MEASURED, "the control never reached the app: it was answered with %d %s"
                       % (c_res.status, c_res.location or ""), artefacts, measurements)
    if not control_ok:
        return Verdict(NOT_PROVEN, "the control failed (%d), so the refusal proves nothing"
                       % c_res.status, artefacts, measurements)
    if not attack_ok:
        code, said = blocked_by_edge(a_res)
        if code:
            # The control worked and the attack was refused by an edge: the class was not tested, and this is a fact
            # about the edge rather than about the application's authorisation.
            return Verdict(BLOCKED, "the edge refused the attack with %d%s; the class was not tested"
                           % (code, (" (%s)" % said) if said else ""), artefacts, measurements)
        return Verdict(NOT_PROVEN, "the attack was refused with %d" % a_res.status, artefacts, measurements)
    return Verdict(NOT_PROVEN, "the attack answered 2xx but the predicate did not hold", artefacts, measurements)


def prove_callback_host(cand, run):
    """A listener on this machine records the server's own request.

    The URL handed to the target carries a per-run nonce in its path. PROVEN when the
    listener logs a request for that path: the target made a request of its own
    choosing to a host it was told about, which is the whole of SSRF.
    """
    log = []
    nonce = run.nonce

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server's spelling
            log.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "method": "GET", "path": self.path,
                        "remote": self.client_address[0],
                        "headers": {k.lower(): v for k, v in self.headers.items()}})
            body = b"zt-callback-ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    except OSError as exc:
        return Verdict(NOT_MEASURED, "the listener would not bind on loopback: %s" % exc, [])
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    # The state this rig is about to change is the listener's inbox. Recording it before the attack is what lets the
    # receipt say the callback arrived during this run rather than being left over from an earlier one.
    listener_before = len(log)
    url = "http://127.0.0.1:%d/%s" % (port, nonce)
    try:
        req = cand["request"]
        path = req["path"].replace("{{CALLBACK}}", urllib.parse.quote(url, safe=""))
        res = http(run, req.get("method", "GET"), path,
                   headers=req.get("headers"), cookie=None)
        deadline = time.time() + cand.get("wait_seconds", 5)
        while time.time() < deadline and not any(nonce in row["path"] for row in log):
            time.sleep(0.1)
    finally:
        server.shutdown()
        server.server_close()

    artefacts = [run.save(cand["id"], "listener-log.json", json.dumps(log, indent=2)),
                 run.save(cand["id"], "attack-response.txt",
                          "%s -> %d\n\n%s" % (path, res.status, res.text[:4000])),
                 run.save(cand["id"], "callback-url.txt", url + "\n")]
    hit = [row for row in log if nonce in row["path"]]
    measurements = {"callback_url": url, "requests_logged": len(log), "nonce_hits": len(hit)}
    if hit:
        return Verdict(PROVEN, "the target fetched the listener: %d request(s) carried the nonce"
                       % len(hit), artefacts, measurements)
    return Verdict(NOT_PROVEN, "no request carrying the nonce reached the listener", artefacts, measurements)


def prove_diff_response(cand, run):
    """A response that differs from a measured baseline by a fixed, repeatable delta.

    The baseline is taken twice: a measurement that is not stable cannot anchor a
    delta, and an unstable baseline is NOT-MEASURED rather than a pass. The attack is
    taken twice too, and the same delta has to come back both times. One run of a
    payload is a coincidence; two runs of the same delta is a measurement.
    """
    base_req = cand["baseline"]
    atk_req = cand["attack"]
    reads = {}
    artefacts = []
    for label, req, times in (("baseline", base_req, 2), ("attack", atk_req, 2)):
        values = []
        bodies = []
        for i in range(times):
            res = http(run, req.get("method", "GET"), req["path"],
                       json_body=req.get("json_body"), form=req.get("form"),
                       headers=req.get("headers"))
            bodies.append(res.text)
            values.append(_measure(res, cand["measure"]))
        reads[label] = {"values": values, "stable": len(set(map(str, values))) == 1}
        artefacts.append(run.save(cand["id"], "%s-response-%d.txt" % (label, 1), bodies[0][:6000]))
        if times > 1:
            artefacts.append(run.save(cand["id"], "%s-response-%d.txt" % (label, 2), bodies[1][:6000]))

    measurements = {"baseline": reads["baseline"]["values"], "attack": reads["attack"]["values"],
                    "measure": cand["measure"]}
    if not reads["baseline"]["stable"]:
        return Verdict(NOT_MEASURED, "the baseline is not stable between two identical requests, "
                                     "so no delta can be attributed to the payload", artefacts, measurements)
    if not reads["attack"]["stable"]:
        return Verdict(NOT_MEASURED, "the attack response is not stable between two identical requests",
                       artefacts, measurements)
    base_v, atk_v = reads["baseline"]["values"][0], reads["attack"]["values"][0]
    want = cand.get("delta", {})
    if "gt_baseline" in want and not atk_v > base_v:
        return Verdict(NOT_PROVEN, "the payload changed nothing: %r vs baseline %r" % (atk_v, base_v),
                       artefacts, measurements)
    if "eq" in want and atk_v != want["eq"]:
        return Verdict(NOT_PROVEN, "the payload produced %r, not %r" % (atk_v, want["eq"]),
                       artefacts, measurements)
    return Verdict(PROVEN, "a repeatable delta: %r against a stable baseline of %r" % (atk_v, base_v),
                   artefacts, measurements)


def _measure(res, how):
    if how.startswith("json_list:"):
        doc = res.json() or {}
        value = _json_get(doc, how.split(":", 1)[1])
        return len(value) if isinstance(value, list) else -1
    if how == "status":
        return res.status
    if how == "length":
        return len(res.body)
    raise Unmeasured("unknown measure %r" % how)


def prove_redirect_chain(cand, run):
    """The Location header leaves the origin, followed hop by hop.

    A 302 to an attacker host is the whole bug. The chain is recorded hop by hop so
    the artefact shows where the visitor would actually land, not just where the
    first answer pointed.
    """
    attacker = cand["attacker_host"]
    path = cand["path"]
    chain = []
    artefacts = []
    # The state this rig is about to change is where a benign request lands. Without that, an app that redirects anywhere
    # by design - a link shortener, an open marketing redirect - reads as a finding for the first path tried.
    control_path = cand.get("control_path")
    if not control_path:
        return Verdict(NOT_MEASURED,
                       "the candidate names no control_path, so nothing shows the app does not redirect off-origin by "
                       "design: a hop without a control is not attributable", artefacts)
    ctl = http(run, "GET", control_path)
    ctl_host = urllib.parse.urlsplit(ctl.location or "").hostname or "" if ctl.location else ""
    artefacts.append(run.save(cand["id"], "control-response.txt",
                              "%s -> %d %s" % (control_path, ctl.status, ctl.location or "")))
    if 300 <= ctl.status < 400 and ctl_host and ctl_host != urllib.parse.urlsplit(run.base_url).hostname:
        return Verdict(NOT_PROVEN,
                       "the control path also leaves the origin (%s), so this app redirects off-origin by design and the "
                       "hop is not attributable to the attack" % ctl_host, artefacts,
                       {"control": {"status": ctl.status, "location": ctl.location}})
    for hop in range(cand.get("max_hops", 3)):
        if hop == 0 and cand.get("method", "GET").upper() == "POST":
            res = http(run, "POST", path, form=cand.get("form"), json_body=cand.get("json_body"))
        else:
            res = http(run, "GET", path)
        entry = {"hop": hop + 1, "url": path, "status": res.status, "location": res.location}
        chain.append(entry)
        if not (300 <= res.status < 400) or not res.location:
            break
        target = urllib.parse.urljoin(run.base_url + path, res.location)
        entry["resolves_to"] = target
        host = urllib.parse.urlsplit(target).hostname or ""
        if host and host != urllib.parse.urlsplit(run.base_url).hostname:
            artefacts.append(run.save(cand["id"], "chain.json", json.dumps(chain, indent=2)))
            return Verdict(PROVEN, "the first answer sends the visitor to %s" % host, artefacts,
                           {"chain": chain, "attacker_host": attacker})
        path = urllib.parse.urlsplit(target).path or "/"
    artefacts.append(run.save(cand["id"], "chain.json", json.dumps(chain, indent=2)))
    if not chain:
        return Verdict(NOT_MEASURED, "no answer was recorded", artefacts)
    last = chain[-1]
    if last["status"] >= 400:
        return Verdict(NOT_PROVEN, "the destination was refused with %d" % last["status"], artefacts,
                       {"chain": chain})
    return Verdict(NOT_PROVEN, "every hop stayed on this origin", artefacts, {"chain": chain})


def prove_file_marker(cand, run):
    """The response carries content that only exists outside the allowed root.

    The canary is a string that lives in a file the public root does not contain, so
    a match is the file, not a hint of it. The same request is sent to the control
    path, which must not contain it: that is what makes the canary mean anything.
    """
    req = cand["request"]
    cookie, ident_headers = None, {}
    artefacts = []
    if cand.get("identity"):
        try:
            cookie, ident_headers = _identity(run, "actor", cand["identity"])
        except Unmeasured as exc:
            return Verdict(NOT_MEASURED, str(exc), artefacts)
    res = http(run, req.get("method", "GET"), req["path"],
               headers=dict(ident_headers, **(req.get("headers") or {})), cookie=cookie)
    control = None
    if not cand.get("control_path"):
        # The control is what makes the canary mean anything: the same request to a path that must not carry it. Without
        # one, a canary that appears proves only that the string is somewhere in the app.
        return Verdict(NOT_MEASURED,
                       "the candidate names no control_path, so nothing shows the canary is not simply present "
                       "everywhere: a marker without a control is a marker of nothing", artefacts)
    control = http(run, "GET", cand["control_path"], cookie=cookie)
    artefacts = artefacts + [run.save(cand["id"], "attack-response.txt", res.text[:8000]),
                             run.save(cand["id"], "headers.txt", json.dumps(dict(res.headers), indent=2))]
    if control is not None:
        artefacts.append(run.save(cand["id"], "control-response.txt", control.text[:8000]))
    if blocked_by_auth(res):
        return Verdict(NOT_MEASURED, "the request never reached the sink: answered with %d %s"
                       % (res.status, res.location or ""), artefacts)
    canary = cand["canary"]
    measurements = {"status": res.status, "content_type": res.content_type,
                    "canary_present": canary in res.text,
                    "control_canary_present": bool(control and canary in control.text)}
    if control is not None and canary in control.text:
        return Verdict(NOT_MEASURED, "the canary is in the control too, so it does not identify the file",
                       artefacts, measurements)
    if canary in res.text:
        return Verdict(PROVEN, "the response carries content from outside the allowed root, and the control does not",
                       artefacts, measurements)
    return Verdict(NOT_PROVEN, "the canary is not in the response (status %d)" % res.status, artefacts,
                   measurements)


def prove_state_change(cand, run):
    """A forbidden action lands, and the app's own read endpoint shows it.

    The action is the thing the workflow forbids. The read is the app telling on
    itself afterwards, through an endpoint that has nothing to do with the attack.
    An action that answers 2xx but leaves the state unchanged is NOT-PROVEN: the
    status code is not the state.
    """
    artefacts = []
    cookie, headers = None, {}
    if cand.get("identity"):
        try:
            cookie, headers = _identity(run, "actor", cand["identity"])
        except Unmeasured as exc:
            return Verdict(NOT_MEASURED, str(exc), artefacts)

    action = cand["action"]
    read_back = cand.get("read_back")
    # The state the rig is about to change, read BEFORE it changes it. Without this the receipt can say "the endpoint now
    # says X" but not "it did not already say X", so an action that answers 2xx and changes nothing reads as a finding -
    # which is the one case this rig's subject cannot afford to get wrong. A state-change candidate with no read endpoint
    # is NOT-MEASURED: there is nothing to read the state through.
    baseline = cand.get("baseline")
    if not read_back and not baseline:
        return Verdict(NOT_MEASURED,
                       "the candidate names no read_back endpoint and no baseline request, so the state before the "
                       "action cannot be read and a change cannot be shown: an action that answers 2xx is not a state",
                       artefacts)
    if read_back:
        before_path = read_back["path"]
        before = http(run, read_back.get("method", "GET"), before_path, cookie=cookie, headers=headers)
    else:
        # A request whose own response carries the state - a quote, a total, a rendered page. The pre-step is the same
        # request with a benign body, and the predicate must not hold there; without it the rig is asking the action's
        # own answer whether the action worked.
        before_path = baseline["path"]
        before = http(run, baseline.get("method", "POST"), before_path,
                      json_body=baseline.get("json_body"), form=baseline.get("form"),
                      cookie=cookie, headers=dict(headers, **(baseline.get("headers") or {})))
    artefacts.append(run.save(cand["id"], "read-before.txt",
                              "%s -> %d\n\n%s" % (before_path, before.status, before.text[:6000])))
    before_held = predicate(before.text, cand["prove"])

    act = http(run, action.get("method", "POST"), action["path"],
               json_body=action.get("json_body"), form=action.get("form"),
               headers=dict(headers, **(action.get("headers") or {})), cookie=cookie)
    artefacts.append(run.save(cand["id"], "action-response.txt",
                              "%s %s -> %d\n\n%s" % (action.get("method", "POST"), action["path"],
                                                     act.status, act.text[:6000])))
    if blocked_by_auth(act):
        return Verdict(NOT_MEASURED, "the action never reached the app: answered with %d %s"
                       % (act.status, act.location or ""), artefacts, {"action_status": act.status})
    if act.status >= 400:
        return Verdict(NOT_PROVEN, "the app refused the action with %d" % act.status, artefacts,
                       {"action_status": act.status})

    doc = act.json() or {}
    if read_back:
        path = read_back["path"]
        for key, value in doc.items():
            path = path.replace("{{%s}}" % key, str(value))
        rb = http(run, read_back.get("method", "GET"), path, cookie=cookie, headers=headers)
        observed = rb.text
        artefacts.append(run.save(cand["id"], "read-back.txt",
                                  "%s -> %d\n\n%s" % (path, rb.status, observed[:6000])))
        read_status = rb.status
    else:
        observed, read_status = act.text, act.status

    shown = predicate(observed, cand["prove"])
    measurements = {"action_status": act.status, "read_status": read_status, "predicate_held": shown,
                    "state_before_held": before_held,
                    "state_read_before": "%s -> %d" % (before_path, before.status)}

    cleanup = cand.get("cleanup")
    if cleanup:
        try:
            http(run, cleanup.get("method", "POST"), cleanup["path"],
                 json_body=cleanup.get("json_body"), form=cleanup.get("form"), cookie=cookie)
        except Exception:  # noqa: BLE001 - cleanup is best effort and never changes the verdict
            pass

    if shown and before_held:
        # The state the predicate names was already there before the action: nothing changed, and the finding is the
        # absence of a change. This is the case the rig could not see before the pre-step existed.
        return Verdict(NOT_PROVEN, "the state the predicate names was already true before the action, so the action "
                                   "changed nothing and there is no finding", artefacts, measurements)
    if shown:
        return Verdict(PROVEN, "the forbidden state is visible through the app's own read and was not there before the "
                               "action", artefacts, measurements)
    return Verdict(NOT_PROVEN, "the action was accepted but the state the predicate names never appeared",
                   artefacts, measurements)


def _interpolate(value, ctx):
    if not isinstance(value, str):
        return value
    for key, got in ctx.items():
        value = value.replace("{{%s}}" % key, str(got))
    return value


def prove_sequence(cand, run):
    """Prepare, capture, replay: a proof that is more than one request.

    Some claims cannot be shown in one request at all. "This token is never invalidated"
    is a statement about the second use; "this coupon can be applied twice" is a statement
    about the second application. A rig that sends one request and reads the answer cannot
    express either, and a weaker proof in its place would be a lie with a receipt.

    Each step may capture a value out of its own response with a regex, and later steps
    interpolate it. The verdict comes from the last step and the candidate's predicate.
    A step that cannot capture what it needs is NOT-MEASURED: the sequence did not run.
    """
    missing = [row for row in (cand.get("requires") or []) if row not in run.proven]
    if missing:
        return Verdict(NOT_MEASURED,
                       "the chain rests on %s, which this run has not proved: a chain over an "
                       "unproven primitive is not a chain" % ", ".join(missing))

    artefacts = []
    ctx = {}
    res = None
    cookie, ident_headers = None, {}
    if cand.get("identity"):
        try:
            cookie, ident_headers = _identity(run, "actor", cand["identity"])
        except Unmeasured as exc:
            return Verdict(NOT_MEASURED, str(exc), artefacts)

    # The state the sequence is about to change, read before it changes it. A baseline is a request of the same shape
    # that must NOT carry the predicate: it shows the endpoint can answer "no", so a "yes" later is not a constant. A
    # sequence whose last step changes state with no baseline is NOT-MEASURED - a POST that answers 200 is not a state.
    baseline = cand.get("baseline")
    last_method = (cand["steps"][-1].get("method") or "GET").upper()
    before_held = None
    if baseline:
        b_body = None
        if baseline.get("json_body"):
            b_body = baseline["json_body"]
        elif baseline.get("form"):
            b_body = baseline["form"]
        b_res = http(run, baseline.get("method", "POST"), baseline["path"],
                     json_body=b_body if baseline.get("json_body") else None,
                     form=b_body if baseline.get("form") else None,
                     headers=dict(ident_headers, **(baseline.get("headers") or {})), cookie=cookie)
        artefacts.append(run.save(cand["id"], "baseline-response.txt",
                                  "%s %s -> %d\n\n%s" % (baseline.get("method", "POST"), baseline["path"],
                                                           b_res.status, b_res.text[:4000])))
        before_held = predicate(b_res.text, cand["prove"])
    elif cand.get("changes_state", last_method not in ("GET", "HEAD")):
        return Verdict(NOT_MEASURED,
                       "the last step changes state (%s) and the candidate names no baseline request, so the state "
                       "before the sequence cannot be read and a change cannot be shown" % last_method, artefacts)

    for i, step in enumerate(cand["steps"]):
        path = _interpolate(step["path"], ctx)
        body = None
        if step.get("json_body"):
            body = {k: _interpolate(v, ctx) for k, v in step["json_body"].items()}
        elif step.get("form"):
            body = {k: _interpolate(v, ctx) for k, v in step["form"].items()}
        res = http(run, step.get("method", "GET"), path,
                   json_body=body if step.get("json_body") else None,
                   form=body if step.get("form") else None,
                   headers=dict(ident_headers, **(step.get("headers") or {})),
                   cookie=cookie)
        artefacts.append(run.save(cand["id"], "step-%02d-response.txt" % (i + 1),
                                  "%s %s -> %d\n\n%s" % (step.get("method", "GET"), path,
                                                          res.status, res.text[:4000])))
        if step.get("capture"):
            match = re.search(step["capture"]["pattern"], res.text)
            if not match:
                return Verdict(NOT_MEASURED,
                               "step %d could not capture %r from its response, so the sequence never ran"
                               % (i + 1, step["capture"]["name"]), artefacts)
            ctx[step["capture"]["name"]] = match.group(1)
        if blocked_by_auth(res):
            return Verdict(NOT_MEASURED, "step %d never reached the app: answered with %d %s"
                           % (i + 1, res.status, res.location or ""), artefacts)
        if step.get("expect_status") and res.status not in step["expect_status"]:
            return Verdict(NOT_PROVEN, "step %d answered %d, not %r"
                           % (i + 1, res.status, step["expect_status"]), artefacts)

    shown = predicate(res.text, cand["prove"])
    measurements = {"steps": len(cand["steps"]), "captured": sorted(ctx),
                    "last_status": res.status, "predicate_held": shown,
                    "state_before_held": before_held,
                    "requires": cand.get("requires") or []}
    if shown and before_held:
        verdict = Verdict(NOT_PROVEN, "the predicate already held on the baseline, before the sequence ran, so the "
                                      "sequence changed nothing and there is no finding", artefacts, measurements)
    elif shown:
        verdict = Verdict(PROVEN, cand.get("prove_reason") or "the last step carried the impact the chain names",
                          artefacts, measurements)
    else:
        verdict = Verdict(NOT_PROVEN, "the last step answered %d and the impact the chain names never "
                                      "appeared" % res.status, artefacts, measurements)

    cleanup = cand.get("cleanup")
    if cleanup:
        steps = cleanup if isinstance(cleanup, list) else [cleanup]
        for step in steps:
            try:
                path = _interpolate(step["path"], ctx)
                body = None
                if step.get("json_body"):
                    body = {k: _interpolate(v, ctx) for k, v in step["json_body"].items()}
                elif step.get("form"):
                    body = {k: _interpolate(v, ctx) for k, v in step["form"].items()}
                res = http(run, step.get("method", "POST"), path,
                           json_body=body if step.get("json_body") else None,
                           form=body if step.get("form") else None,
                           headers=dict(ident_headers, **(step.get("headers") or {})), cookie=cookie)
                if step.get("capture"):
                    match = re.search(step["capture"]["pattern"], res.text)
                    if match:
                        ctx[step["capture"]["name"]] = match.group(1)
            except Exception:  # noqa: BLE001 - cleanup never changes the verdict
                pass
    return verdict


def prove_race(cand, run):
    """The timing rig's race arm, adapted to this rig interface.

    zt_timing.Run owns the transport, the token bucket and the hard budget; this adapts a zt_rigs.Run into one so the
    race rig is reachable from the same dispatch as every other rig. The candidate's own budget is passed through, and
    the timing rig refuses a plan over it with zero requests sent - that refusal is its own, not this adapter's.
    """
    import zt_timing
    budget = int(cand.get("request_budget") or 400)
    timing_run = zt_timing.Run(os.path.join(run.artefact_root, cand.get("id", "RACE")),
                               run.base_url, budget=budget,
                               rate=float(cand.get("rate_per_s") or 8.0),
                               burst=int(cand.get("concurrency") or 8))
    verdict = zt_timing.prove_race(cand, timing_run)
    return Verdict(verdict.status, verdict.reason, timing_run.saved, verdict.measurements)


def prove_time_delta(cand, run):
    """The timing rig's time-delta arm, adapted the same way."""
    import zt_timing
    budget = int(cand.get("request_budget") or 400)
    timing_run = zt_timing.Run(os.path.join(run.artefact_root, cand.get("id", "TIME")),
                               run.base_url, budget=budget,
                               rate=float(cand.get("rate_per_s") or 8.0),
                               burst=int(cand.get("concurrency") or 1))
    verdict = zt_timing.prove_time_delta(cand, timing_run)
    return Verdict(verdict.status, verdict.reason, timing_run.saved, verdict.measurements)


RIGS = {
    "browser": prove_browser,
    "race": prove_race,
    "time_delta": prove_time_delta,
    "two_sessions": prove_two_sessions,
    "callback_host": prove_callback_host,
    "diff_response": prove_diff_response,
    "redirect_chain": prove_redirect_chain,
    "file_marker": prove_file_marker,
    "state_change": prove_state_change,
    "sequence": prove_sequence,
}


def prove(candidate, run):
    """Run one candidate's rig. Unknown rigs are unmeasured, never a pass."""
    rig = RIGS.get(candidate.get("rig"))
    if not rig:
        return Verdict(NOT_MEASURED, "no rig named %r exists" % (candidate.get("rig"),))
    try:
        return rig(candidate, run)
    except Unmeasured as exc:
        return Verdict(NOT_MEASURED, str(exc))
    except Exception as exc:  # noqa: BLE001 - a rig that crashes measured nothing
        return Verdict(NOT_MEASURED, "the rig raised %s: %s" % (type(exc).__name__, exc))
