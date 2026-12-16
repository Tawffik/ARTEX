---
name: frameable-surface
description: "Invoke this skill when the question is whether a page can be framed by a third-party origin (clickjacking / UI redress). It decides the server-side question from response headers with a single request, states the falsifier before the request is sent, and refuses to claim impact it cannot demonstrate."
---

# Frameable Surface (clickjacking, decided by headers, proved by a browser)

A page is frameable when its response carries neither `X-Frame-Options` nor a
`Content-Security-Policy` `frame-ancestors` directive. That is the whole
server-side question, and one unauthenticated GET answers it. Impact is a
separate claim and needs a browser.

## The method

1. **State the falsifier before the request.** Falsifier: a response header
   carries `frame-ancestors` or `X-Frame-Options`. If it does, the hypothesis is
   false and the row is closed. Write the falsifier into the goal or the work
   note before sending anything.
2. **Send exactly one request.** No parameters, no body, no cookies, no
   redirect-following beyond what the row's budget allows, no follow-up probe of
   the same host. One request per host per assessment unless the scope document
   says otherwise.
3. **Record the evidence, not a summary.** Capture the full response headers and
   the URL, through the recording proxy so the receipt exists: the exchange id
   is the artifact. A finding whose request has no captured receipt is not a
   finding.
4. **Decide, then stop.** Frameable or not frameable, in one line, with the
   header that decided it. "Not measured" is a legitimate outcome and must be
   said as such, never softened into "probably".

## Header reading, exactly

- `X-Frame-Options: DENY` or `SAMEORIGIN` → not frameable by a third-party
  origin. `ALLOW-FROM` is obsolete and treated as no protection.
- `Content-Security-Policy: frame-ancestors 'none'` or a specific origin list
  without a wildcard → not frameable by any other origin.
- `frame-ancestors *` or a wildcard that covers the attacker origin → frameable.
- Neither header, on an HTML response → frameable.
- A JSON, XML or plain-text body that is not rendered as a document is not a
  clickjacking surface at all; say that instead of reporting a missing header.

## When impact is in scope

Only after the header decision, and only if the scope document allows browser
work: load the page in the browser tool, confirm the document renders inside a
frame from a different origin, and stop at the demonstration. Do not build a
weaponised overlay, do not lure a real user, do not test on an authenticated
session you were not given.

## What this skill forbids

- Reporting "missing X-Frame-Options" as a vulnerability by itself. It is a
  condition; the finding needs the class of action the frame would enable
  (credential action, payment, destructive button) named from the page itself.
- Sending a second request to confirm what the first already answered.
- Any claim of impact without a browser observation recorded in the same task.
