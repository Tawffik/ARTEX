---
name: zt-cors
description: "Invoke this skill when the question is a CORS hypothesis (ZT table rows: CORS-ORIGIN-REFLECTED). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# CORS (ZT attack table, 1 row)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## CORS-ORIGIN-REFLECTED  (key ZT-0254, class CORS)

- **Hypothesis (source to sink):** attacker-controlled the Origin header reaches the response's CORS headers.
- **Filter that should stop it:** an allowlist of origins, and credentials only for those
- **Bypass variants:** ['any origin', 'a subdomain of the allowed domain', 'an origin with a suffix the check forgot', 'null']
- **Falsifier:** The response carries no allow-origin for the attacker's origin, twice: either the header is absent or it names an origin the browser will not match.
- **Proof rig:** diff_response - proof required: the response allows the attacker's origin with credentials, against a baseline with no Origin
- **Planted lab case:** CORS-ORIGIN-REFLECTED
- **Note:** The proof is the header pair, not the body: allow-origin plus allow-credentials is what makes another page able to read it.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
