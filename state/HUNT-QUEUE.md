# Hunt queue

One target at a time. A target leaves this list only with a CLOSE row naming one
of three reasons: the falsifier fired, the constraint set is exhausted, or the
value is spent. A target that cannot produce a controlable hypothesis is dropped
with the reason recorded - it is not parked.

## CLOSED - dropped before any request

### id.corporatetools.com (Keycloak realm, OAuth/OIDC authorisation)
Dropped 2026-12-17. Reason: **the constraint set is empty, not the falsifier.**
The mechanism is the right one - a `client_id` and `redirect_uri` we supply
select an authorisation decision we do not control - but every test of it needs a
registered client as the control, and the realm's dynamic client registration
refuses to create one (`insufficient_scope`, "Policy 'Trusted Hosts' rejected
request to client-registration service. Details: Host not trusted", round 6).
No client, no control, and by the hunt order's rule the hypothesis is dropped
rather than sent to see what happens. This is the SK-078 defect repeating: a test
whose control cannot be constructed is not a test.
Two further gates were unverified at the time of the drop: the duplicate history
(no platform session on this box) and a re-read of the scope CSV. Both would have
had to pass before the first request.

## CORRECTION - recorded 2026-12-17

The queue entry for `id.corporatetools.com` was wrong for a day. That host resolves
and serves nothing: seven paths tried (`/`, `/admin/`, `/realms/`, the realm path, its
discovery document, `/resources/`, `/robots.txt`), every one `404 text/plain`, 0 bytes.
The realm is served by `id.northwestregisteredagent.com` under base path `/auth`, and
the discovery document's own `issuer` says so. Map the issuer, never the queue name.

## QUEUED - next candidates, with what would have to be true

| Candidate | Mechanism (value we supply selects data we do not own) | Control that must exist before a request | Status |
|---|---|---|---|
| `builder-api.corporatetools.com` | a site/preview identifier selects a rendered site we do not own | a preview id we are entitled to see, plus one we are not, both unauthenticated | untested - needs a preview id from public surface |
| `ats.corporatetools.com` | an applicant or job identifier selects a record we do not own | a second identity, or an unauthenticated read path | untested - likely needs an account, which is a registration decision, not a technical one |
| `icarus-callbacks.corporatetools.com` | a callback identifier or token selects a job we did not create | a callback id we own, to compare against one we do not | untested |
| `data-map-client-docs.corporatetools.com` | published docs naming internal endpoints or keys | none - this is a disclosure question, single request | untested |

Nothing here is sent until its control can be constructed and the duplicate gate
can be read.
