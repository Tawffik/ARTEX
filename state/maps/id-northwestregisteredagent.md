# Deep map: id.northwestregisteredagent.com (Keycloak realm `northwestregisteredagent.com`)

Phase: mapping only. No live test of a candidate vulnerability has been sent; every
request below is an unauthenticated GET of a document the target publishes to anyone.
Requests: 13 total, 1 per 1.2 s, `X-HackerOne-Handle: tawfiksolimantawfik` on each.

## 1. Hosts and services

| Host | What it is | Called by the frontend? | Evidence |
|---|---|---|---|
| `id.northwestregisteredagent.com` | Keycloak, base path `/auth`, realm `northwestregisteredagent.com` | yes - this is the login/account origin | `GET /auth/realms/northwestregisteredagent.com` -> 200, 702 B |
| `id.corporatetools.com` | resolves, serves nothing on any path tried | no | 7 paths, all `404 text/plain`, 0 bytes |
| `api.corporatetools.com` | OIDC discovery copy + API | yes (API) | round 2, round 6 |
| `www.corporatetools.com` | WordPress | yes (site) | rounds 5, 7, 8 |

The issuer in the discovery document is the authoritative one:
`https://id.northwestregisteredagent.com/auth/realms/northwestregisteredagent.com`.
`id.corporatetools.com` is inventory, not a surface.

## 2. Endpoints the realm publishes

From `GET /auth/realms/northwestregisteredagent.com/.well-known/openid-configuration` (200, 7,593 B):

| Endpoint | Path |
|---|---|
| authorization | `/auth/realms/{r}/protocol/openid-connect/auth` |
| token | `/auth/realms/{r}/protocol/openid-connect/token` |
| introspection | `/auth/realms/{r}/protocol/openid-connect/token/introspect` |
| userinfo | `/auth/realms/{r}/protocol/openid-connect/userinfo` |
| end_session | `/auth/realms/{r}/protocol/openid-connect/logout` |
| registration | `/auth/realms/{r}/clients-registrations/openid-connect` |
| revocation | `/auth/realms/{r}/protocol/openid-connect/revoke` |
| device authorization | `/auth/realms/{r}/protocol/openid-connect/auth/device` |
| CIBA backchannel | `/auth/realms/{r}/protocol/openid-connect/ext/ciba/auth` |
| PAR (pushed authorization) | `/auth/realms/{r}/protocol/openid-connect/ext/par/request` |

Declared capabilities: `response_types` include `token`, `id_token`, `code token`,
`code id_token token` - the implicit-style flows are enabled at realm level, not only
code flow. PKCE accepts `plain` and `S256`. Grant types include `password`,
`client_credentials`, `token-exchange`, `uma-ticket`, `jwt-bearer`, `device_code`, CIBA,
**and a vendor extension: `urn:corptools:params:oauth:grant-type:magic-code`** - a
custom grant type the estate runs inside its own IdP. That string is the single most
interesting thing on this host, because it is code someone wrote, not configuration
someone toggled.

## 3. Endpoints the UI reaches, from the bundle

Account console: `GET /auth/realms/{r}/account/` -> 200, 4,415 B, title "Account
Management", one script: `/auth/resources/m60xi/account/keycloak.v3/assets/main-YR-28UU6.js`
(566,925 B, fetched).

Paths present in that bundle: `/credentials`, `/linked-accounts`,
`/linked-accounts/`, `/organizations`, `/sessions/devices`, `/verifiable-credentials`,
`/issued-verifiable-credentials`, `/protocol/openid-connect/userinfo`.

Source map: `main-YR-28UU6.js.map` -> **404**. The original route definitions are not
published, so the bundle is the ceiling for static reading; the next depth step is the
network tab of a real session, which needs an account and therefore his decision.

## 4. What each authenticates with, authorises on, and returns when refused

| Endpoint | Authenticates with | Authorises on | Unauthenticated answer |
|---|---|---|---|
| realm metadata, discovery | nothing | nothing (public documents) | 200 |
| account console HTML | nothing for the shell | session for data | 200 shell, data 401 |
| registration | client registration token / Trusted Hosts policy | host allow-list | 403 `insufficient_scope`, "Host not trusted" (round 6) |
| token | client authentication + grant | client + user consent/roles | 400/401 |
| authorization | client_id + redirect_uri | client's registered redirect list | 400 without params |
| userinfo | bearer access token | token scope | 401 |

## 5. Trust boundary and crossings

```
browser ──(1)──> id.northwestregisteredagent.com/auth  [Keycloak: authenticates, issues tokens]
   │                        │
   │                        └──(2)──> api.corporatetools.com  [API: authorises on the bearer token]
   │                                            │
   └──(3)──> www.corporatetools.com [WordPress: its own session, separate from the IdP]
```

Crossings, and whether the value is re-checked on the far side:

1. **browser -> Keycloak**: `client_id`, `redirect_uri`, `state`, `nonce`,
   `code_challenge`. Re-checked: `redirect_uri` against the client's registered list -
   this is the crossing the registration policy guards, and the one that decides
   whether an open-redirect-shaped hypothesis can exist at all.
2. **Keycloak -> API**: the bearer token. Re-checked: signature and claims, but what
   the API authorises on (roles, `sub`, tenant claim) is not visible from outside. This
   is the crossing where "two components disagree about who may see an object" would
   live, and it cannot be mapped further without a token.
3. **browser -> WordPress**: a separate session with no relationship to the IdP
   (rounds 5/7 found no user enumeration and no unpublished content).

## 6. Hypotheses the map supports - none sent

- **H1, custom grant `urn:corptools:params:oauth:grant-type:magic-code`.** A vendor
  grant type is custom code inside the token endpoint. Hypothesis: it accepts a
  parameter set the standard grants validate and it does not. Falsifier: the token
  endpoint refuses the grant with `unsupported_grant_type` for every parameter shape.
  Control: the same request with a standard grant that must fail the same way.
  Blocked on: a client_id. No client, no control.
- **H2, implicit flows enabled.** `response_types` include `token` and `id_token`.
  Hypothesis: a client registered with implicit returns tokens in the fragment to a
  redirect_uri that a third party controls. Falsifier: the authorization endpoint
  refuses the redirect_uri for every registered client we can name. Blocked on: naming
  a registered client - none is discoverable unauthenticated.
- **H3, PAR / CIBA endpoints.** Hypothesis: PAR accepts a request object for a client
  that is not the caller's. Falsifier: 401/400 for every client_id tried. Blocked on:
  the same client_id problem.

All three die on the same missing control, which is the SK-078 defect at the level of
the whole host: without a registered client there is no control, and without a control
there is no request.

## 7. What the map still cannot answer

- Whether the API at `api.corporatetools.com` re-checks the token's tenant claim. Needs
  a token.
- Whether any client is registered with implicit or with a wildcard redirect. Needs
  either a client list (authenticated) or a client_id from a bundle elsewhere.
- What `magic-code` does. The string is public; its parameter contract is not.

Next depth step, cheapest first: the frontend bundles of `www.corporatetools.com` and
`ct-frontend.corporatetools.com` (in scope, public), looking for a `client_id` and for
API base URLs the UI calls. A `client_id` found there unblocks H1-H3 without an account.

---

# Bundle map: where a client_id would live (2026-12-17, second pass)

Requests: 6, unauthenticated GETs of public pages and their scripts, 1.2 s apart.

## What was read

| URL | Status | Bytes | What it is |
|---|---|---|---|
| `https://www.corporatetools.com/` | 200 | 122,687 | WordPress front page |
| `https://ct-frontend.corporatetools.com/` | 403 | 111 | edge block (XML error) |
| `/wp-content/themes/corptools/dist/scripts.D0DNV3tU.js` | 200 | 110,340 | theme bundle - no auth strings at all |
| `https://www.corporatetools.com/login/` | 200 | 80,351 | login page |
| `/wp-content/plugins/frontend-wp-corptools-plugin/dist/LoginApp.js` | 200 | 3,193 | Vue login app entry |
| (config blob inside the login page) | - | 17,197 | `window.corptoolsConfig` |

## What the login page actually is

Not a Keycloak client. `LoginApp.js` is a Vue app that reads `window.corptoolsConfig`
and posts to WordPress: `ajaxUrl = https://www.corporatetools.com/wp-admin/admin-ajax.php`,
`restUrl = https://www.corporatetools.com/wp-json/`. No `client_id`, no `realm`, no
`/auth/` anywhere in the bundle or the config. **The WordPress login and the Keycloak
realm are two separate identity systems**, and the realm's clients are not reachable
from this frontend.

So the client_id hypothesis is not answered here, and the honest conclusion is that
`www.corporatetools.com` cannot supply it. The realm's clients belong to whatever
product uses `accounts.northwestregisteredagent.com`, which is a different surface.

## Hosts the config names, and their scope status

| Host | Named in | In scope? |
|---|---|---|
| `marketing-api.at.corporatetools.com` | `marketingApiRoot` | yes - `*.corporatetools.com` |
| `tokenizer.onlineaccount.net` | `tokenizerApiRoot` | yes - `*.onlineaccount.net` |
| `embed.securepay.onlineaccount-payments.com` | `paymentIframe.embedServiceUrl` | **NO** - `onlineaccount-payments.com` is not `onlineaccount.net` and not a corporatetools host. Must not be touched. |

That last row is a scope trap worth recording: a config string that looks like the
same brand, one hyphen away from in-scope, and a payment iframe is exactly where an
unwary round would send a request.

## Also noted

`clientIP` is rendered into the page config by the server (`64.70.115.205` on this
request), which means the page is server-rendered per client and not cached - relevant
to any cache-poisoning question later, and harmless on its own.

---

# accounts.northwestregisteredagent.com - the bounded last look (2026-12-17)

Requests: 4, public GETs, 1.2s apart.

## What the host is

The product surface that uses the realm. Its root (200, 9,512 B) carries an inline
script that explains the wiring in its own words: *"accounts.<brand>: the realm is
<brand>, and getKeycloakUri() fills VITE_KC_URL_REALM"*, and the app bundle builds
`https://id.{host}/auth/` from the host suffix, falling back to
`https://id.corporatetools.com/auth/`. The bundle (`index-CCGQoSyi.js`, 65,440 B,
served from `ct-frontend.corporatetools.com/builds/2.57.45/...`) is keycloak-js, with
`clientId` supplied at runtime, not baked in.

## The client_id search: not found, and here is exactly where it would have been

`window.__kcFeaturesRequest = fetch('/api/v1/features', ...)` in the root page is the
pre-login config fetch. That endpoint answers **200 with 11,333 bytes and 292 flags**
- and contains no `clientId`, no `realm`, no Keycloak URL. So the client_id is not
published by this host either, and by the bound set before the pass, the realm leaves
the queue with "no control constructible".

## What the same request did find - H4, information disclosure

`GET https://accounts.northwestregisteredagent.com/api/v1/features` returns the
estate's **internal feature-flag map to an unauthenticated caller**: 292 flags,
including

- the MCP write surface: `mcp_client_company_details_write_tools`,
  `mcp_client_account_contact_write_tools`, `mcp_client_document_upload`,
  `mcp_client_email_tools` (and which of them are off: `mcp_client_hosting_wordpress_tools`,
  `mcp_client_production_preview_tools`, `mcp_client_document_fill_tools`)
- authentication posture: `2fa_disable_legacy_logins`, `2fa_allow_legacy_no_website_logins`,
  `2fa_disable_v2_mobile_auth_endpoints`, `security_signup_caller_auth_enforce`,
  `security_signup_caller_auth_disabled`
- payment and AI capability: `apple_pay_checkout_*`, `ai_autoclose_*`, `ai_chat_*`

Hypothesis: an unauthenticated caller can read the estate's internal capability map,
which names which privileged write tools are live and which authentication paths are
disabled. Falsifier: the endpoint refuses unauthenticated callers, or the payload is a
static public marketing list rather than internal flags. Control: the same request
without the handle header, and one request to a sibling `/api/v1/` path that should
401 - to show the endpoint is selectively open rather than the whole API being public.

Status: **observed, not submitted.** The duplicate gate is unread and the hunt order
forbids a live test of a candidate before it is. This is the strongest artefact the map
has produced and it costs nothing to hold.

## Scope note

Everything above is on `accounts.northwestregisteredagent.com` (named in scope) and the
bundle served from `ct-frontend.corporatetools.com` (`*.corporatetools.com`). The
payment iframe host named in the www config, `embed.securepay.onlineaccount-payments.com`,
was **not** contacted - it is not `onlineaccount.net` and not a corporatetools host.
