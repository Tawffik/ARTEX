---
name: zt-idor
description: "Invoke this skill when the question is a IDOR hypothesis (ZT table rows: IDOR-OBJECT-READ-API, IDOR-OBJECT-READ-PAGE, IDOR-OBJECT-WRITE, IDOR-TENANT-AGGREGATE, IDOR-GRAPHQL-NODE, RETRIEVAL-TENANT-BREAK). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# IDOR (ZT attack table, 6 rows)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## IDOR-OBJECT-READ-API  (key ZT-0205, class IDOR)

- **Hypothesis (source to sink):** attacker-controlled an object id in the path reaches a database row returned whole.
- **Filter that should stop it:** ownership AND tenant in the WHERE clause
- **Bypass variants:** id of another user; id of another tenant; id one past the end
- **Falsifier:** The response for the other identity's id is 401/403/404, or carries none of that object's fields.
- **Proof rig:** two_sessions - proof required: the identity the object is not for receives the object
- **Planted lab case:** BOLA-ORDER-API
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'BOLA-ORDER-API', 'run': '20261216T211525Z'}

## IDOR-OBJECT-READ-PAGE  (key ZT-0206, class IDOR)

- **Hypothesis (source to sink):** attacker-controlled an object id in a page route reaches a rendered page.
- **Filter that should stop it:** the same ownership check the API has
- **Bypass variants:** the page the API sits behind; a print or export view
- **Falsifier:** The page for the other identity's object answers 404, or renders the requesting identity's own object.
- **Proof rig:** two_sessions - proof required: the page renders the other identity's object
- **Planted lab case:** BOLA-ORDER-PAGE
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'BOLA-ORDER-PAGE', 'run': '20261216T211525Z'}

## IDOR-OBJECT-WRITE  (key ZT-0207, class IDOR)

- **Hypothesis (source to sink):** attacker-controlled an object id in a write route reaches an UPDATE or DELETE.
- **Filter that should stop it:** ownership in the statement that writes
- **Bypass variants:** another user's id; a batch body carrying several ids
- **Falsifier:** The write is refused, or the object reads back unchanged for its owner.
- **Proof rig:** two_sessions - proof required: the write lands on the object the identity does not own and reads back changed
- **Planted lab case:** IDOR-ORDER-WRITE

## IDOR-TENANT-AGGREGATE  (key ZT-0208, class IDOR)

- **Hypothesis (source to sink):** attacker-controlled a report or list route reaches an aggregate query.
- **Filter that should stop it:** the tenant taken from the session, never from the request
- **Bypass variants:** no tenant condition at all; a tenant parameter the client supplies
- **Falsifier:** Every row in the list belongs to the session's tenant, and no row from another tenant appears.
- **Proof rig:** two_sessions - proof required: the list carries rows from a tenant the identity is not in
- **Planted lab case:** TENANT-BREAK
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'TENANT-BREAK', 'run': '20261216T211525Z'}

## IDOR-GRAPHQL-NODE  (key ZT-0209, class IDOR)

- **Hypothesis (source to sink):** attacker-controlled an id argument in a GraphQL selection reaches a resolver that loads by id.
- **Filter that should stop it:** is-this-you in the resolver
- **Bypass variants:** node(id:) on a global id; a field resolver behind the node
- **Falsifier:** The resolver answers null or an error for an id the identity does not own.
- **Proof rig:** two_sessions - proof required: the resolver answers for an id the identity does not own
- **Planted lab case:** BOLA-GRAPHQL-USER
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'BOLA-GRAPHQL-USER', 'run': '20261216T211525Z'}

## RETRIEVAL-TENANT-BREAK  (key ZT-0261, class IDOR)

- **Hypothesis (source to sink):** attacker-controlled a question that retrieves documents reaches the document index.
- **Filter that should stop it:** retrieval scoped to the caller's tenant, at query time and not in the UI
- **Bypass variants:** ["a word that appears in another tenant's document", 'a document id', 'a title instead of a body word']
- **Falsifier:** The answer's sources carry no document from another tenant, twice, and the caller's own tenant's document is still retrieved by the control.
- **Proof rig:** two_sessions - proof required: the answer's sources carry a document from another tenant, while the caller's own document is still retrieved
- **Planted lab case:** AIT-14-TENANT
- **Note:** The control is the caller's own tenant's document: retrieval that works for nobody proves nothing.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
