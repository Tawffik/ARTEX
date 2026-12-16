---
name: zt-security-misconfiguration
description: "Invoke this skill when the question is a Security misconfiguration hypothesis (ZT table rows: FEATURE-FLAG-CLIENT-SET). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Security misconfiguration (ZT attack table, 1 row)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## FEATURE-FLAG-CLIENT-SET  (key ZT-0255, class Security misconfiguration)

- **Hypothesis (source to sink):** attacker-controlled a parameter or cookie naming a feature reaches the flag the server reads to enable a feature.
- **Filter that should stop it:** flags decided on the server and never read from the client
- **Bypass variants:** ['flag=adminTools', 'flag in a cookie', 'flag in a header the client controls']
- **Falsifier:** The feature answers the same with and without the parameter, twice: the flag is the server's, and asking for it changes nothing.
- **Proof rig:** diff_response - proof required: the feature answers as enabled when the request asked for it, against a baseline that did not
- **Planted lab case:** CONF-FLAG-CLIENT
- **Note:** A flag the client sets is a permission the client grants itself.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
