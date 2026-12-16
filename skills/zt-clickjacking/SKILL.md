---
name: zt-clickjacking
description: "Invoke this skill when the question is a Clickjacking hypothesis (ZT table rows: CLICKJACKING-FRAMEABLE). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Clickjacking (ZT attack table, 1 row)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## CLICKJACKING-FRAMEABLE  (key ZT-0243, class Clickjacking)

- **Hypothesis (source to sink):** attacker-controlled the page that performs an action reaches the visitor's click.
- **Filter that should stop it:** framing refused on the route that can act
- **Bypass variants:** ['an iframe', 'a frame with a transparent overlay', 'framing the action route directly']
- **Falsifier:** The framed page does not render inside the attacker's page: the frame never fires its load, or the browser reports the frame as refused.
- **Proof rig:** browser - proof required: a real browser loads the attacker's page and the framed action page renders inside it
- **Planted lab case:** CLICKJACKING-FRAMEABLE
- **Note:** The proof is that the frame loaded, which the framing page can see; a page that refuses the frame never fires the load.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
