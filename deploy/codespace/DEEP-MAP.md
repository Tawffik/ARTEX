# DEEP MAP - the phase before hypotheses

He was explicit: do not answer quickly, understand the whole target, take it apart
piece by piece, and see how the pieces talk to each other. JS files, backend files,
how the frontend talks to the backend, how the services and endpoints connect.

So this phase comes before any hypothesis, and it is measured in artefacts, not time.

## What "understood" means

You have finished the map when you can answer these from files, not from memory:

1. Every host and service the target runs, and which of them the frontend actually
   calls. A host nobody calls is not a surface, it is inventory.
2. Every endpoint the frontend can reach, with the parameter names it sends. Taken
   from the bundles and the network, not guessed from the URL shape.
3. Every endpoint that exists but is not reachable from the UI. Those are the
   interesting ones, and they are found in bundles, source maps, and error paths.
4. For each endpoint: what it authenticates with, what it authorises on, and what it
   returns when you are not allowed.
5. Where the trust boundary actually sits. Which checks happen in the browser, which
   in the API, and which in a service behind the API.
6. How the pieces authenticate to each other: cookies, bearer tokens, service tokens,
   internal headers, signed requests.

## How to build it

Frontend. Pull every JS bundle. Beautify them. Extract route tables, API base URLs,
parameter names, feature flags, and any endpoint string that appears but is never
called from the UI. Source maps where they exist are the fastest path to the original
route definitions.

Backend surface. Enumerate the API from the outside: what the frontend calls, what the
OpenAPI or discovery documents expose, and what the error responses reveal about
routing. Record the status and body of every unauthenticated request, including the
ones that refuse you.

Services and endpoints. For each service, record how it is reached and what it trusts.
A service that trusts a header the frontend can set is a different target from one
that validates a token.

The connections. This is the part that produces findings and the part that gets
skipped. Draw it: browser to API, API to service, service to storage, and every place
a value crosses from one to the next. Mark on each crossing whether the value is
re-checked on the far side.

## Where hypotheses come from

A hypothesis comes from the map, not from a class list. The three shapes worth writing:

- A value the frontend supplies that the far side does not re-check.
- An endpoint the UI never calls, reachable with a token you can obtain.
- Two components that disagree about who is allowed to see the same object.

Each one still needs a falsifier and a control before the request, as the hunt order
says. Depth is not a licence to skip the control - it is what makes a control
possible, because you know what ordinary behaviour looks like.

## What depth is not

It is not volume. Two hundred requests without a map is the same as twenty. The map is
the deliverable; the requests are how you confirm it.

It is also not permission to work a target forever. The map has an end, defined above,
and when it is reached you write hypotheses from it and work them.

## On the duplicate gate

The gate applies to submitting, not to understanding. You can map and hypothesise
while the gate is unread. You may not send a request that would constitute a live test
of a candidate vulnerability until the gate is read and the target is selected.

Mapping is reading what the target publishes to anyone. That is always allowed inside
scope.
