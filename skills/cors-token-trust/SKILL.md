---
name: cors-token-trust
description: "Invoke this skill when deciding whether a cross-origin policy lets another site read authenticated responses (CORS misconfiguration, credential reflection, permissive token trust), including OIDC and API discovery documents. It decides with one Origin-bearing request per endpoint and refuses to call reflection a vulnerability without a credentialed read."
---

# CORS and Token Trust

A reflected `Access-Control-Allow-Origin` is a configuration fact. It becomes a
vulnerability only when the response is readable cross-origin **and** carries
something the browser attached on its own (cookies, HTTP auth) or something the
attacker cannot otherwise obtain.

## The method

1. **One request per endpoint, with one Origin header.** Use a clearly foreign
   origin such as `https://example.invalid`. Record the response's
   `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials` and
   `Vary: Origin`.
2. **Falsifier, stated first.** Falsifier: the response echoes a fixed origin, or
   omits `Allow-Credentials`, or the document it serves carries no state or
   credential. Any of these closes the row for a credentialed read.
3. **Classify what the document is.** A discovery or metadata document that is
   public by design (`.well-known/openid-configuration`, a JWKS, a public config
   endpoint) can reflect any origin and still be harmless: nothing secret is
   read. Say "reflection on a public document", not "CORS vulnerability". That
   distinction is the whole value of this skill.
4. **Only then look for the credentialed read.** If the endpoint serves
   per-user data, the test is whether a browser request with the user's cookie
   would return that data to the foreign origin. Without a session you were
   given, the honest answer is "credentialed read not tested" - state it.
5. **Note the preflight.** `Allow-Credentials: true` plus a reflected origin is
   the dangerous pair; a reflected origin without credentials is readable but
   not authenticated, and its severity depends on what the body contains.

## Evidence and honesty

- The request and the response headers, captured through the recording proxy, as
  exchange ids.
- Never report the reflection alone as a finding. Report: what the document is,
  whether credentials were allowed, and whether a credentialed read was tested.
- A wildcard `*` with `Allow-Credentials: true` is invalid per the fetch spec and
  browsers refuse it; note it as a defect, not as an exploit path.
