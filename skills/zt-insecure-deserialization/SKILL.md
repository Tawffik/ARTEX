---
name: zt-insecure-deserialization
description: "Invoke this skill when the question is a Insecure deserialization hypothesis (ZT table rows: DESERIALIZATION-BLIND, DESERIALIZATION-REFLECTED). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Insecure deserialization (ZT attack table, 2 rows)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## DESERIALIZATION-BLIND  (key ZT-0238, class Insecure deserialization)

- **Hypothesis (source to sink):** attacker-controlled a serialized blob accepted by an importer (a saved view, a session, a cache entry) reaches a reviver that turns a type tag into a call.
- **Filter that should stop it:** a deserializer that accepts data types only, and a type allowlist
- **Bypass variants:** ['the marker split so a text filter misses it', 'a nested value', 'a marker with an escape that the parser resolves']
- **Falsifier:** No request carrying the run's nonce reaches the listener, and the blob is refused: the importer stores data and nothing of it runs.
- **Proof rig:** callback_host - proof required: the revived value makes a request of its own choosing to a listener we control, carrying the run's nonce
- **Planted lab case:** DESER-BLIND
- **Note:** Blind: the importer stores the view and shows nothing of what the revived value did.

## DESERIALIZATION-REFLECTED  (key ZT-0239, class Insecure deserialization)

- **Hypothesis (source to sink):** attacker-controlled a serialized blob accepted by an importer reaches a reviver whose result is stored and rendered.
- **Filter that should stop it:** data types only, no function revival, a type allowlist
- **Bypass variants:** ['a function marker whose return value is rendered', 'a marker with an escape the text filter misses']
- **Falsifier:** The stored view carries the blob's literal string, twice, or the blob is refused: our canary never becomes a value the importer computed.
- **Proof rig:** diff_response - proof required: the stored view carries the value our revived function returned
- **Planted lab case:** DESER-REFLECTED
- **Note:** The importer's own output is the proof, so the measure is the stored title and not the blob.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
