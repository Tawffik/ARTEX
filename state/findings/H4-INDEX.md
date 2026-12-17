# H4 - unauthenticated feature-flag disclosure on accounts.northwestregisteredagent.com

Status: **observed, controlled, drafted, unsubmitted.** Duplicate gate unread.
This file is the pointer record. It deliberately carries no flag literals: this repository is
public, and a full dump of a live target's internal flags does not belong in it.

| Field | Value |
|---|---|
| Endpoint | `GET https://accounts.northwestregisteredagent.com/api/v1/features` |
| Status / size | 200, 11,333 B, `Content-Type: text/html` (body is JSON) |
| Payload sha256 | `7c21eb69087c31ce9f5219f2797e2f796cb3ff431f864215e23ef17b3b8c1098` |
| Flags | 292 booleans (155 true / 137 false) |
| Scope | explicit `URL` asset, bounty-eligible, `max_severity: critical` (scope export sha256 `9bbc85e0...`) |
| Held draft | outside this repository; a copy is with the parent agent. sha256 `f7a11c460995bdbecd85642412c83df8042be6339edf4d400630e20e7bff1d44` |

## Why it is a finding shape and not a marketing list

Counted from the payload, not estimated:

- **39** flags name the estate's internal MCP tool groups, 30 of them true. Three of those true ones are
  admin groups; refund request, refund status, document upload and request-transcript tooling are true;
  nine are false, which maps which parts of the same surface are dark.
- **12** flags describe authentication control state (9 `2fa_*`, 3 `security_*`). One pair disagrees with
  itself: customer legacy logins are disabled and the employee legacy login is hidden in the frontend,
  while the backend switch that would disable employee legacy logins is not set. A caller-authentication
  control for signup exists and is neither enforced nor explicitly disabled.
- **22** flags describe a separate card-tokenisation service: what it projects, plus two published mode
  flags, one for a degraded-mTLS mode and one for a credential-swap capability, both currently false.
- The remaining **219** are product and operations toggles. Those are the reason the endpoint looks
  innocuous at a glance and the reason it was worth reading the other 73.

## Control result (2026-12-17)

Same request, four ways: with our handle header and our UA, with the handle header and a Chrome UA, with
**no** handle header and full browser headers on a fresh connection, and with no headers at all. The three
browser-shaped arms returned byte-identical payloads (same sha256). The headerless arm was blocked by
Cloudflare bot management with the interstitial page - a client-shape decision, not an authorisation one.
The prefix `/api/v1/features/nope` returns the identical object, so the handler is mounted on the prefix.

Sibling `/api/v1/` paths answer with a Cloudflare 403 page rather than a JSON 401, so they do **not**
prove selective authorisation. That arm is recorded as inconclusive; unauthenticated access rests on the
no-credential arm alone. `/api/v2/features` is `403 AccessDenied` from S3 via CloudFront - a separate,
private v2 stack.

Not measured: authenticated comparison (no account on this provider, none created), second egress (no
proxy available), and reachability of any tool group from `mcp.northwestregisteredagent.com` (in scope,
critical, not contacted).

## Next read this unlocks

`mcp.northwestregisteredagent.com` - explicit `URL` asset, `max_severity: critical`, and the payload above
names the tool groups it would expose. Read its published surface before anything else on this realm.
