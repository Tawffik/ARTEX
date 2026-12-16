---
name: zt-field-level-over-exposure
description: "Invoke this skill when the question is a Field-level over-exposure hypothesis (ZT table rows: FIELD-OVEREXPOSURE). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Field-level over-exposure (ZT attack table, 1 row)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## FIELD-OVEREXPOSURE  (key ZT-0210, class Field-level over-exposure)

- **Hypothesis (source to sink):** attacker-controlled the client's selection reaches the row handed to the selection as-is.
- **Filter that should stop it:** a per-type field allowlist
- **Bypass variants:** password_hash, reset_token, internal flags
- **Falsifier:** The response omits the field the type must not publish, whatever the client asks for.
- **Proof rig:** two_sessions - proof required: the response carries a field the type must not publish
- **Planted lab case:** FIELD-OVEREXPOSURE-GRAPHQL
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'FIELD-OVEREXPOSURE-GRAPHQL', 'run': '20261216T211525Z'}

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
