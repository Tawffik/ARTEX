---
name: zt-json-parser-differential
description: "Invoke this skill when the question is a JSON parser differential hypothesis (ZT table rows: JSON-DUPLICATE-KEY). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# JSON parser differential (ZT attack table, 1 row)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## JSON-DUPLICATE-KEY  (key ZT-0258, class JSON parser differential)

- **Hypothesis (source to sink):** attacker-controlled a JSON document with the same key twice reaches the validator and the parser.
- **Filter that should stop it:** duplicate keys refused before anything reads the document
- **Bypass variants:** ['the permissive value first and the privileged one last', 'the reverse', 'a duplicate nested one level down']
- **Falsifier:** The applied value is the value the validator saw, twice, or the document is refused: a duplicate key changes nothing that is applied.
- **Proof rig:** diff_response - proof required: the applied value is the one the validator did not see, against a baseline with a single key
- **Planted lab case:** JSON-DUPLICATE-KEY
- **Note:** Two readers of one document is the defect; which one wins is only the symptom.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
