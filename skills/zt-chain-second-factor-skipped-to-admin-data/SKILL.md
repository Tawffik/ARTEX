---
name: zt-chain-second-factor-skipped-to-admin-data
description: "Invoke this skill when the question is a Chain: second factor skipped to admin data hypothesis (ZT table rows: CHAIN-UNPAID-FACTOR-ADMIN). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Chain: second factor skipped to admin data (ZT attack table, 1 row)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## CHAIN-UNPAID-FACTOR-ADMIN  (key ZT-0233, class Chain: second factor skipped to admin data)

- **Hypothesis (source to sink):** attacker-controlled a session that still owes its second factor reaches the identity resolution every route trusts.
- **Filter that should stop it:** the session resolved only when every factor is paid
- **Bypass variants:** []
- **Falsifier:** the second step cannot consume what the first produces: a pending session is sent to the factor page and the admin function answers nothing
- **Proof rig:** sequence - proof required: the second step carries the impact, on the session the first step resolved as an identity
- **Planted lab case:** CHAIN-UNPAID-FACTOR-ADMIN
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'CHAIN-UNPAID-FACTOR-ADMIN', 'run': '20261216T212741Z'}

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
