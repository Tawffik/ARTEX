---
name: zt-ssrf
description: "Invoke this skill when the question is a SSRF hypothesis (ZT table rows: SSRF-CALLBACK-DIRECT). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# SSRF (ZT attack table, 1 row)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## SSRF-CALLBACK-DIRECT  (key ZT-0224, class SSRF)

- **Hypothesis (source to sink):** attacker-controlled a URL the server fetches reaches the server's own network position.
- **Filter that should stop it:** a host allowlist, no redirects followed
- **Bypass variants:** loopback; link-local metadata; a listener on a port the allowlist forgot
- **Falsifier:** No request carrying the nonce reaches the listener inside the wait, while the endpoint itself answers.
- **Proof rig:** callback_host - proof required: a listener on our machine records the server's request carrying our nonce
- **Planted lab case:** SSRF-CALLBACK
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'SSRF-CALLBACK', 'run': '20261216T211525Z'}

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
