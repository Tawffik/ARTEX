---
name: zt-sql-injection
description: "Invoke this skill when the question is a SQL injection hypothesis (ZT table rows: SQLI-BOOLEAN-DELTA, SQLI-ERROR-DELTA, SQLI-TIME-DELTA). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# SQL injection (ZT attack table, 3 rows)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## SQLI-BOOLEAN-DELTA  (key ZT-0221, class SQL injection)

- **Hypothesis (source to sink):** attacker-controlled a search term pasted into a statement reaches the query.
- **Filter that should stop it:** a bound parameter
- **Bypass variants:** {'generator': 'sqli_surface', 'engine_parameter': True, 'ref': '_knowledge/method/sqli-surface.json', 'generated_by': 'scripts/zt_bypass.py', 'why': "The bypass column for SQLi is generated from the engine's own function surface and from construct substitution, not from a payload list: the engine is an input, so the column cannot be a fixed list of strings."}
- **Falsifier:** The payload's row count is the baseline's, or the baseline is not stable enough for a delta to be attributed to the payload.
- **Proof rig:** diff_response - proof required: the row count moves by a repeatable delta against a stable baseline
- **Planted lab case:** SQLI-BOOLEAN
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'SQLI-BOOLEAN', 'run': '20261216T211525Z'}

## SQLI-ERROR-DELTA  (key ZT-0222, class SQL injection)

- **Hypothesis (source to sink):** attacker-controlled a term that breaks the statement reaches an error message or a 500.
- **Filter that should stop it:** bound parameter, and errors not echoed
- **Bypass variants:** {'generator': 'sqli_surface', 'engine_parameter': True, 'ref': '_knowledge/method/sqli-surface.json', 'generated_by': 'scripts/zt_bypass.py', 'why': "The bypass column for SQLi is generated from the engine's own function surface and from construct substitution, not from a payload list: the engine is an input, so the column cannot be a fixed list of strings."}
- **Falsifier:** The error state appears for the control as well, so it does not distinguish the payload from an ordinary bad term.
- **Proof rig:** diff_response - proof required: the error state appears for the payload and not for the control
- **Planted lab case:** SQLI-ERROR

## SQLI-TIME-DELTA  (key ZT-0223, class SQL injection)

- **Hypothesis (source to sink):** attacker-controlled a term that makes the query sleep reaches response time.
- **Filter that should stop it:** bound parameter
- **Bypass variants:** {'generator': 'sqli_surface', 'engine_parameter': True, 'ref': '_knowledge/method/sqli-surface.json', 'generated_by': 'scripts/zt_bypass.py', 'why': "The bypass column for SQLi is generated from the engine's own function surface and from construct substitution, not from a payload list: the engine is an input, so the column cannot be a fixed list of strings."}
- **Falsifier:** The response time is inside the noise floor measured on the control, across repeated samples.
- **Proof rig:** none in the table - proof required: the response time moves by a fixed delta, measured more than once
- **Note:** needs a timing rig: the delta is in seconds, and one sample is not a measurement

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
