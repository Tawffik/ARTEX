---
name: zt-open-redirect
description: "Invoke this skill when the question is a Open redirect hypothesis (ZT table rows: REDIRECT-OPEN-SCHEME-RELATIVE, REDIRECT-OPEN-ABSOLUTE, REDIRECT-OPEN-PATH-NORMALISED). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Open redirect (ZT attack table, 3 rows)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## REDIRECT-OPEN-SCHEME-RELATIVE  (key ZT-0225, class Open redirect)

- **Hypothesis (source to sink):** attacker-controlled a next/return parameter reaches the Location header.
- **Filter that should stop it:** the resolved value re-checked, not the input
- **Bypass variants:** //evil.example; /\evil.example; /..//evil.example
- **Falsifier:** The destination is refused, or the Location resolves to a host that is this one.
- **Proof rig:** redirect_chain - proof required: the Location resolves to a host that is not ours
- **Planted lab case:** REDIRECT-OPEN
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'REDIRECT-OPEN', 'run': '20261216T211525Z'}

## REDIRECT-OPEN-ABSOLUTE  (key ZT-0226, class Open redirect)

- **Hypothesis (source to sink):** attacker-controlled a next parameter reaches the Location header.
- **Filter that should stop it:** an allowlist of paths on this site
- **Bypass variants:** https://evil.example; https:/evil.example; javascript:
- **Falsifier:** The destination is refused, or the Location resolves to a host that is this one.
- **Proof rig:** redirect_chain - proof required: the Location resolves to a host that is not ours
- **Planted lab case:** REDIRECT-ABSOLUTE

## REDIRECT-OPEN-PATH-NORMALISED  (key ZT-0227, class Open redirect)

- **Hypothesis (source to sink):** attacker-controlled a path that normalises reaches the Location header.
- **Filter that should stop it:** the value that leaves is the value that was judged
- **Bypass variants:** /..//evil.example: judged on-site, sent scheme-relative
- **Falsifier:** The value that leaves is the value that was judged, and it resolves on this origin.
- **Proof rig:** redirect_chain - proof required: the Location resolves to a host that is not ours
- **Planted lab case:** REDIRECT-DOTSEG

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
