---
name: zt-code-injection
description: "Invoke this skill when the question is a Code injection hypothesis (ZT table rows: CODE-INJECTION-BLIND, CODE-INJECTION-REFLECTED). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Code injection (ZT attack table, 2 rows)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## CODE-INJECTION-BLIND  (key ZT-0236, class Code injection)

- **Hypothesis (source to sink):** attacker-controlled an expression or template a person writes (a pricing rule, a formula, a filter) reaches an evaluator: eval, new Function, a template engine.
- **Filter that should stop it:** an allowlist of the grammar the expression may use, or no evaluator at all
- **Bypass variants:** ['a function expression', 'a call to a global the blocklist forgot', 'string concatenation into the evaluator', "a value the expression's own type coerces"]
- **Falsifier:** No request carrying the run's nonce reaches the listener, and the expression is refused: the value the app returns is the one the formula's own arithmetic gives.
- **Proof rig:** callback_host - proof required: the expression makes a request of its own choosing to a listener we control, carrying the run's nonce
- **Planted lab case:** CODE-INJ-BLIND
- **Note:** Blind: the app shows only the computed value, so the proof is the outbound request the expression makes.

## CODE-INJECTION-REFLECTED  (key ZT-0237, class Code injection)

- **Hypothesis (source to sink):** attacker-controlled an expression a person writes reaches an evaluator whose result is returned.
- **Filter that should stop it:** an allowlist of the grammar, or no evaluator
- **Bypass variants:** ['a function expression that returns a canary', 'the canary placed in a field the response echoes', 'an operator the allowlist omits']
- **Falsifier:** The response carries the value the app's own formula gives, twice, or the expression is refused: our canary appears only as echoed input and never as the computed result.
- **Proof rig:** diff_response - proof required: the app returns the value our expression computed, not the value its own formula would compute
- **Planted lab case:** CODE-INJ-REFLECTED
- **Note:** The proof is the value, which is why the measure is the result field and not the echoed expression: an app that echoes the input and refuses it would otherwise look proven.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
