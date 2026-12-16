---
name: zt-business-logic
description: "Invoke this skill when the question is a Business logic hypothesis (ZT table rows: LOGIC-MASS-ASSIGNMENT, LOGIC-PRICE-FROM-CLIENT, LOGIC-NEGATIVE-QUANTITY, LOGIC-STATE-SKIP). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Business logic (ZT attack table, 4 rows)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## LOGIC-MASS-ASSIGNMENT  (key ZT-0217, class Business logic)

- **Hypothesis (source to sink):** attacker-controlled every key of a request body reaches an UPDATE built from those keys.
- **Filter that should stop it:** a fixed list of fields the client may set
- **Bypass variants:** role; tenant_id; a field the form never showed
- **Falsifier:** The field the client was never allowed to set is absent from the app's own read after the write.
- **Proof rig:** state_change - proof required: the app's own read shows the field the client was never allowed to set
- **Planted lab case:** LOGIC-MASS-ASSIGNMENT
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'LOGIC-MASS-ASSIGNMENT', 'run': '20261216T211525Z'}

## LOGIC-PRICE-FROM-CLIENT  (key ZT-0218, class Business logic)

- **Hypothesis (source to sink):** attacker-controlled a price in the request body reaches the order total written to the database.
- **Filter that should stop it:** the catalogue is the only source of a price
- **Bypass variants:** price 0; price 1; a negative price
- **Falsifier:** The order total is the catalogue price, not the number the request carried.
- **Proof rig:** state_change - proof required: the order is stored at the attacker's number, read back through the app
- **Planted lab case:** LOGIC-PRICE-FROM-BODY
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'LOGIC-PRICE-FROM-BODY', 'run': '20261216T211525Z'}

## LOGIC-NEGATIVE-QUANTITY  (key ZT-0219, class Business logic)

- **Hypothesis (source to sink):** attacker-controlled a quantity reaches a total.
- **Filter that should stop it:** a whole number of at least one
- **Bypass variants:** -1; -3; 0.5; 1e9
- **Falsifier:** The quantity is refused, or the total the app computes is never below zero.
- **Proof rig:** state_change - proof required: the total the app computes is one the rule forbids
- **Planted lab case:** LOGIC-NEGATIVE-QUANTITY
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'LOGIC-NEGATIVE-QUANTITY', 'run': '20261216T211525Z'}

## LOGIC-STATE-SKIP  (key ZT-0220, class Business logic)

- **Hypothesis (source to sink):** attacker-controlled a status the client names reaches the workflow column.
- **Filter that should stop it:** the server owns the transitions
- **Bypass variants:** straight to shipped; paid without payment; cancelled back to new
- **Falsifier:** The transition is refused, and the order's status is unchanged in the app's own read.
- **Proof rig:** state_change - proof required: the workflow reaches a state the transition rules forbid
- **Planted lab case:** LOGIC-STATUS-SKIP
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'LOGIC-STATUS-SKIP', 'run': '20261216T211525Z'}

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
