---
name: zt-path-traversal
description: "Invoke this skill when the question is a Path traversal hypothesis (ZT table rows: TRAVERSAL-READ, TRAVERSAL-WRITE). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Path traversal (ZT attack table, 2 rows)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## TRAVERSAL-READ  (key ZT-0228, class Path traversal)

- **Hypothesis (source to sink):** attacker-controlled a file name reaches a file read.
- **Filter that should stop it:** resolve first, then ask whether the result is still inside
- **Bypass variants:** ../; ....//; absolute path; encoded separators
- **Falsifier:** The response carries no content from outside the root, and the control carries the same absence.
- **Proof rig:** file_marker - proof required: the response carries content that only exists outside the allowed root
- **Planted lab case:** TRAVERSAL-FILES
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'TRAVERSAL-FILES', 'run': '20261216T211525Z'}

## TRAVERSAL-WRITE  (key ZT-0229, class Path traversal)

- **Hypothesis (source to sink):** attacker-controlled a file name on upload reaches a file write.
- **Filter that should stop it:** a generated name and a resolved prefix check
- **Bypass variants:** ../ in the multipart filename; a name with a .png suffix that still traverses
- **Falsifier:** No file lands outside the upload root, and the name that was written reads back inside it.
- **Proof rig:** file_marker - proof required: a file lands outside the upload root and reads back
- **Planted lab case:** TRAVERSAL-WRITE

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
