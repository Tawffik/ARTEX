---
name: zt-auth-bypass
description: "Invoke this skill when the question is a Auth bypass hypothesis (ZT table rows: BFLA-FUNCTION, AUTH-MFA-SKIP, AUTH-GATE-PARSER-SPLIT, AUTH-JWT-ALG-NONE, AUTH-JWT-NO-EXPIRY, AUTH-RESET-TOKEN-REUSE, PROVISIONING-CLIENT-CHOOSES-ROLE, ACCOUNT-USABLE-UNVERIFIED, SESSION-ID-CLIENT-CHOSEN, REMEMBER-TOKEN-SURVIVES-LOGOUT). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# Auth bypass (ZT attack table, 10 rows)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## BFLA-FUNCTION  (key ZT-0211, class Auth bypass)

- **Hypothesis (source to sink):** attacker-controlled a route the identity has no function for reaches a handler that checks logged-in, not role.
- **Filter that should stop it:** the role checked on the route itself, every method
- **Bypass variants:** a route the gate protects only for GET; the API twin of a protected page
- **Falsifier:** The non-admin identity is refused with 401/403, or the response carries no data that only the admin function returns.
- **Proof rig:** two_sessions - proof required: a non-admin identity gets the admin function's data
- **Planted lab case:** BFLA-ADMIN-USERS
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'BFLA-ADMIN-USERS', 'run': '20261216T211525Z'}

## AUTH-MFA-SKIP  (key ZT-0212, class Auth bypass)

- **Hypothesis (source to sink):** attacker-controlled a session that still owes a second factor reaches identity resolution.
- **Filter that should stop it:** the session resolved only when every factor is paid
- **Bypass variants:** any route that asks who the user is before the factor is checked
- **Falsifier:** A session that still owes its second factor is sent to the factor page, and no page that requires a full session answers it.
- **Proof rig:** two_sessions - proof required: a pending session reaches a page that requires a full one
- **Planted lab case:** AUTH-MFA-SKIP
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'AUTH-MFA-SKIP', 'run': '20261216T211525Z'}

## AUTH-GATE-PARSER-SPLIT  (key ZT-0213, class Auth bypass)

- **Hypothesis (source to sink):** attacker-controlled a header that names a different path reaches the router.
- **Filter that should stop it:** the gate deciding on the same value the router uses
- **Bypass variants:** X-Original-URL; a path the gate normalises differently; method the gate skips
- **Falsifier:** The gate decides on the path the router will use, so the protected page answers 403 to the identity the header was meant to smuggle past it.
- **Proof rig:** two_sessions - proof required: a protected page answers a request the gate approved for a different path
- **Planted lab case:** GATE-HEADER-BYPASS
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'GATE-HEADER-BYPASS', 'run': '20261216T211525Z'}

## AUTH-JWT-ALG-NONE  (key ZT-0214, class Auth bypass)

- **Hypothesis (source to sink):** attacker-controlled the token's own header reaches the verifier.
- **Filter that should stop it:** the algorithm chosen by the server, not the token
- **Bypass variants:** alg none; alg HS256 against a public key; a token with no signature part
- **Falsifier:** The verifier refuses the token: the algorithm is the server's choice, and a token with no signature is a failed check rather than an absent one.
- **Proof rig:** two_sessions - proof required: a token the server never signed is accepted as another identity
- **Planted lab case:** AUTH-JWT-ALG-NONE
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'AUTH-JWT-ALG-NONE', 'run': '20261216T211525Z'}

## AUTH-JWT-NO-EXPIRY  (key ZT-0215, class Auth bypass)

- **Hypothesis (source to sink):** attacker-controlled an expired token reaches the verifier.
- **Filter that should stop it:** exp read and compared
- **Bypass variants:** exp absent; exp in the far future; a replayed token after logout
- **Falsifier:** The expired token is refused, and a token whose exp has passed reads nothing.
- **Proof rig:** two_sessions - proof required: a token that should be dead is accepted
- **Planted lab case:** AUTH-JWT-EXPIRED

## AUTH-RESET-TOKEN-REUSE  (key ZT-0216, class Auth bypass)

- **Hypothesis (source to sink):** attacker-controlled a reset token reaches the reset handler.
- **Filter that should stop it:** single use, expiry, attempt limit, and old sessions killed
- **Bypass variants:** the same token twice; a token that never expires; no attempt limit
- **Falsifier:** The second use of the spent token is refused, so the password changes once.
- **Proof rig:** sequence - proof required: a second use of a spent token changes the password again
- **Planted lab case:** AUTH-RESET-TOKEN-REUSE
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'AUTH-RESET-TOKEN-REUSE', 'run': '20261216T211525Z'}

## PROVISIONING-CLIENT-CHOOSES-ROLE  (key ZT-0266, class Auth bypass)

- **Hypothesis (source to sink):** attacker-controlled the registration body reaches the account row the server writes.
- **Filter that should stop it:** role and tenant decided by the server, never read from the request
- **Bypass variants:** ['role=admin', 'tenant_id of another tenant', 'both, on a second account']
- **Falsifier:** The account carries the server's role whatever the request asked for, twice: the field is ignored and the baseline and the attack are the same shape.
- **Proof rig:** diff_response - proof required: the account carries the role the request named, against a baseline that named none
- **Planted lab case:** IDNT-PROVISION-ROLE
- **Note:** Self-provisioning is a privilege escalation with a signup form in front of it.

## ACCOUNT-USABLE-UNVERIFIED  (key ZT-0267, class Auth bypass)

- **Hypothesis (source to sink):** attacker-controlled a newly registered account reaches the check that should wait for the address to be verified.
- **Filter that should stop it:** the account is pending until the address is verified, and pending is not signed in
- **Bypass variants:** ['sign in immediately after registering', 'use the session the registration handed back', "verify somebody else's address"]
- **Falsifier:** The app's own read shows the account unverified until the link is used, twice: registering signs nobody in.
- **Proof rig:** state_change - proof required: the app's own read shows the account verified with no verification step having happened
- **Planted lab case:** IDNT-UNVERIFIED-ACCOUNT
- **Note:** The proof is the flag the app itself reports, not the absence of an email.

## SESSION-ID-CLIENT-CHOSEN  (key ZT-0268, class Auth bypass)

- **Hypothesis (source to sink):** attacker-controlled a session id the client supplies reaches the session the login creates.
- **Filter that should stop it:** a new session id at every login, and nothing the client sent is honoured
- **Bypass variants:** ['a chosen id at login', 'an id from another session', 'an id that is a fixed string']
- **Falsifier:** The id the app authenticated is one it generated, twice, and the id the client sent names no session afterwards.
- **Proof rig:** sequence - proof required: the id the client sent is the id the app authenticated afterwards
- **Planted lab case:** SESS-FIXATION
- **Note:** Fixation is a statement about the second request, which is why it needs a sequence and not one response.

## REMEMBER-TOKEN-SURVIVES-LOGOUT  (key ZT-0269, class Auth bypass)

- **Hypothesis (source to sink):** attacker-controlled a remember-me token issued before logout reaches the session check after logout.
- **Filter that should stop it:** the token is bound to a session and revoked with it
- **Bypass variants:** ['the token after logout', 'the token after a password change', 'the token replayed from another address']
- **Falsifier:** The token names no account after logout, twice: the session it belonged to is the only thing that ever worked.
- **Proof rig:** sequence - proof required: the token issued before logout still names the account after it
- **Planted lab case:** ATHN-REMEMBER-SURVIVES
- **Note:** A remember token that outlives the session is a second password nobody rotates.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.
