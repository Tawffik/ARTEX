---
name: zt-chain-privilege-escalation
description: "Invoke this skill when the question is a Chain: privilege escalation hypothesis (ZT table rows: CHAIN-ROLE-ESCALATION). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Chain: privilege escalation (ZT attack table, 1 row)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## CHAIN-ROLE-ESCALATION  (key ZT-0231, class Chain: privilege escalation)

- **Hypothesis (source to sink):** attacker-controlled a body field the client may not set reaches the role the authorisation check reads.
- **Filter that should stop it:** a fixed list of fields the client may set, and a role check on the function
- **Bypass variants:** []
- **Falsifier:** the second step cannot consume what the first produces: the role stays user, and the admin function refuses it
- **Proof rig:** sequence - proof required: the second step carries the impact, with the value the first step wrote interpolated between them
- **Planted lab case:** CHAIN-ROLE-ESCALATION
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'CHAIN-ROLE-ESCALATION', 'run': '20261216T212741Z'}

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
