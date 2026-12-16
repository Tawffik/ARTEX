---
name: zt-saml
description: "Invoke this skill when the question is a SAML hypothesis (ZT table rows: SAML-UNSIGNED-ASSERTION, SAML-SIGNATURE-WRAPPING, SAML-RELAYSTATE-REDIRECT). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# SAML (ZT attack table, 3 rows)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## SAML-UNSIGNED-ASSERTION  (key ZT-0240, class SAML)

- **Hypothesis (source to sink):** attacker-controlled a SAMLResponse posted to the assertion consumer service reaches the NameID read out of an assertion, turned into a session.
- **Filter that should stop it:** a signature over the assertion, verified against the IdP's key, before the name is read
- **Bypass variants:** ['an assertion with no Signature at all', 'a Signature element that covers nothing', 'an assertion signed by a key the SP does not know']
- **Falsifier:** The SP refuses the unsigned assertion, twice, or starts a session for nobody: a signed assertion for the same person still works, so a refusal cannot be explained by a dead endpoint.
- **Proof rig:** two_sessions - proof required: the identity the assertion names is the identity the SP starts a session for, while the honest flow proves the endpoint works
- **Planted lab case:** SAML-UNSIGNED
- **Note:** Two identities in the sense that matters: the person who posts the assertion, and the person it names.

## SAML-SIGNATURE-WRAPPING  (key ZT-0241, class SAML)

- **Hypothesis (source to sink):** attacker-controlled a SAMLResponse carrying more than one assertion reaches the assertion the SP reads the identity from.
- **Filter that should stop it:** the identity read from the bytes the signature covers, and only those
- **Bypass variants:** ['a signed assertion followed by an unsigned one', "an unsigned assertion inside the signed one's extension", 'the signature moved to a sibling']
- **Falsifier:** The session the SP starts is for the identity the signature covers, or the response is refused: the unsigned assertion in the same document changes nothing.
- **Proof rig:** two_sessions - proof required: the session the SP starts is for the identity in the unsigned assertion, while the signed one belongs to somebody else
- **Planted lab case:** SAML-WRAPPING
- **Note:** The bug is the distance between 'a signature is present' and 'the signature covers the name I read'.

## SAML-RELAYSTATE-REDIRECT  (key ZT-0242, class SAML)

- **Hypothesis (source to sink):** attacker-controlled the RelayState the SP carries through the sign-in flow reaches the redirect the SP issues after the assertion is consumed.
- **Filter that should stop it:** RelayState restricted to a path on this site
- **Bypass variants:** ['//host/path', 'https://host/path', 'a path that starts with a slash and a backslash']
- **Falsifier:** The Location the SP answers with stays on this site, twice: a RelayState naming another host is answered with the site's own path.
- **Proof rig:** redirect_chain - proof required: the Location the SP answers with leaves the origin, followed hop by hop
- **Planted lab case:** SAML-RELAYSTATE
- **Note:** The sign-in flow is where people trust the page they land on, which is why this is a row of its own and not a duplicate of the open redirect class.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
