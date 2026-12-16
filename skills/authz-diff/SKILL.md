---
name: authz-diff
description: "Invoke this skill when testing whether an object or function can be reached without the authorization the application intends (BOLA, IDOR, BFLA) on an API or web app, especially where no second account exists. It defines the unauthenticated differential that can prove a boundary failure without touching another user's data."
---

# Authorization Differential (BOLA / IDOR / BFLA without a second account)

An access-control finding exists only when a boundary is shown to be absent.
Without a second account the honest proof is a differential across identities
the caller already has: none, a stale token, a token for a lower role, or an
identifier the application should not serve to this caller.

## The method

1. **Name the boundary first.** Write down the rule the application intends:
   "object X belongs to user A, and B must not read it", or "this endpoint is
   admin-only". A test with no stated rule is a probe, not a hypothesis.
2. **Build the smallest differential.** Three requests at most: the control
   (the caller's own authorized object), the test (another identifier or no
   credential), and nothing else. Compare status code, body shape and length,
   not just the body text.
3. **Falsifier, stated up front.** Falsifier: the test request is refused
   (401/403), or returns a body that is byte-identical to a refused control, or
   returns an object the caller legitimately owns. Any of those closes the row.
4. **Never take data you were not given.** If a test request returns another
   user's record, stop at the first record, record only its existence and shape,
   and do not page, download or exfiltrate. The boundary failure is the finding;
   the data is not evidence you need.
5. **No enumeration.** Sequential identifier walking is out of bounds unless the
   scope document explicitly permits it. Two identifiers, chosen to differ in
   ownership, are enough.

## Reading the differential honestly

- Same body for own object and foreign object → boundary absent, but confirm the
  foreign object actually exists (a 200 with an error envelope is not access).
- Different status codes → boundary present, row closed.
- Rate limiting or a WAF in the way → not measured. Say so.
- A 200 that returns an empty object for both → inconclusive; the endpoint may
  hide existence. Not a finding.

## Evidence

The recorded exchange ids of the control and the test request, side by side, in
the same task. A finding must let a reader replay both and see the same
difference without any further work.
