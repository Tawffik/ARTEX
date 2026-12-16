---
name: zt-http-parameter-pollution
description: "Invoke this skill when the question is a HTTP parameter pollution hypothesis (ZT table rows: HPP-GATE-AND-APP). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# HTTP parameter pollution (ZT attack table, 1 row)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## HPP-GATE-AND-APP  (key ZT-0256, class HTTP parameter pollution)

- **Hypothesis (source to sink):** attacker-controlled a repeated parameter reaches the two parsers that read it.
- **Filter that should stop it:** one parameter, one value: a repeat is refused
- **Bypass variants:** ['tag=public&tag=admin', 'tag=admin&tag=public', 'a repeated parameter in the body']
- **Falsifier:** The response reflects the same value the gate checked, twice, or the repeat is refused: no value reaches the query that the gate did not see.
- **Proof rig:** diff_response - proof required: the response reflects the value the gate did not check, against a baseline with one value
- **Planted lab case:** HPP-GATE-AND-APP
- **Note:** The bug is the disagreement, so the proof has to show both readings in one response.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
