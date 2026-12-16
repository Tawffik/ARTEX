---
name: zt-command-injection
description: "Invoke this skill when the question is a Command injection hypothesis (ZT table rows: CMD-INJECTION-BLIND, CMD-INJECTION-REFLECTED). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Command injection (ZT attack table, 2 rows)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## CMD-INJECTION-BLIND  (key ZT-0234, class Command injection)

- **Hypothesis (source to sink):** attacker-controlled a body field a person types (a host name, a file name, an address) reaches a command line a shell parses.
- **Filter that should stop it:** metacharacters escaped, or an argument list passed with no shell at all
- **Bypass variants:** ['; command', 'newline then command', '| command', '`command`', '$(command)', 'argument that begins with -']
- **Falsifier:** No request carrying the run's nonce reaches the listener, and the field is either refused or run as a single argument: the box answers the name it was given and nothing else.
- **Proof rig:** callback_host - proof required: the target makes a request of its own choosing to a listener we control, carrying the run's nonce
- **Planted lab case:** CMDI-BLIND
- **Note:** Blind: nothing of the second command's output is shown, so the proof has to be the request the box makes, not the response.

## CMD-INJECTION-REFLECTED  (key ZT-0235, class Command injection)

- **Hypothesis (source to sink):** attacker-controlled a body field a person types reaches a command line whose output is returned.
- **Filter that should stop it:** metacharacters escaped, or no shell in the path
- **Bypass variants:** ['newline then command', '; command', 'a separator the blocklist omits']
- **Falsifier:** The response to the payload is the same as the response to a plain name, twice, or the field is refused: no output of a second command appears anywhere in it.
- **Proof rig:** diff_response - proof required: the command's output in the response differs from a stable baseline by the output of a command we chose
- **Planted lab case:** CMDI-REFLECTED
- **Note:** The same sink as the blind row with the output visible, so the proof can be the output itself.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
