---
name: zt-chain-second-factor-skipped-to-another-tenant-s-object
description: "Invoke this skill when the question is a Chain: second factor skipped to another tenant's object hypothesis (ZT table rows: CHAIN-UNPAID-FACTOR-BOLA). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Chain: second factor skipped to another tenant's object (ZT attack table, 1 row)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## CHAIN-UNPAID-FACTOR-BOLA  (key ZT-0265, class Chain: second factor skipped to another tenant's object)

- **Hypothesis (source to sink):** attacker-controlled a session that still owes its second factor reaches an object read that trusts the session and not the tenant.
- **Filter that should stop it:** the second factor paid AND the object's tenant checked
- **Bypass variants:** ['the pending session sent straight to the object', 'the object id of another tenant']
- **Falsifier:** the second step cannot consume what the first produces: the pending session is sent to the factor page and the object is refused
- **Proof rig:** sequence - proof required: the other tenant's object is read by a session that never paid the factor
- **Planted lab case:** CHAIN-UNPAID-FACTOR-BOLA
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'CHAIN-FORGED-ADMIN-REPORT', 'run': '20261216T212741Z'}
- **Note:** Both halves are refused on their own in the fixed build; together they are another tenant's data.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
