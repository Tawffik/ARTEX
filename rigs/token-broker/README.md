# token-broker - one request, two identities, the difference printed

Built 2026-12-17 as P1 after the deep-chain lane's finding that the binding constraint on every hosted target is not a missing class but a missing way to make an authenticated request from outside the browser.

## What it is

`broker.py` makes one HTTP request as a named identity and prints the request and the response verbatim, with the credential redacted by length so a reader can see one was sent and cannot see which. With `--diff` it runs the same request as a second identity, prints both, and states whether the outcomes differ. That differential is the evidence for a cross-tenant or broken-access-control finding: same request, two identities, the difference between the two responses.

It never prints a credential, it reads credentials from files that should be `0600`, and it paces two seconds between the two identities.

## What was proven, and where

Proven against `lab_target.py`, a two-identity target shipped beside it: identity A may read `/admin`, identity B may read `/ok` only. Three rows, and the third is the one that matters, because a rig that always shouts is worse than no rig.

```
### ROW 1 allowed: identity A on /admin
  GET http://127.0.0.1:18099/admin
  Authorization: Bearer [redacted:34]
  status 200 (66 bytes)
  {"identity": "A", "resource": "/admin", "data": "identity A only"}

### ROW 2 refused: same request, A then B, expected 200 then 403
  A: status 200, 66 bytes
  B: status 403, 79 bytes
  verdict: DIFFERS ON STATUS - the same request produced different outcomes for the two identities
  expected 200 then 403: as expected

### CONTROL: both identities allowed on /ok - the rig must not shout
  A: status 200, 75 bytes
  B: status 200, 75 bytes
  verdict: SAME STATUS, DIFFERENT BODY - not a discriminator on status.
           bodies can differ for a harmless reason such as an identity echo; read them first
  exit=2
```

The control row found a real defect on its first run: the first version of the comparison treated a differing body as a discrimination, so an identity echo in the response body made the rig shout on a request both identities were allowed. The fix is that status is the default discriminator, a same-status-different-body result exits 2 and says why, and only `--compare body` treats body content as the difference.

## Usage

```
python3 broker.py --cred A.key --method GET  --url https://api.example/v1/thing
python3 broker.py --cred A.key --diff B.key --method GET --url https://api.example/v1/thing --expect 200,403
python3 broker.py --cred A.key --method POST --url ... --data '{"a":1}' --header 'Content-Type: application/json'
python3 broker.py --cred A.key --auth-header 'X-Api-Key' --auth '{token}' ...
```

Exit codes: `0` the run behaved as labelled, `1` usage or transport error, `2` the differential did not discriminate (or did not match `--expect`).

`lab_target.py` regenerates two fresh tokens, writes them `0600`, and serves the three routes. Run the target and the broker in the same shell call, because a detached server is killed when the call returns:

```
python3 lab_target.py . > lab.log 2>&1 & SRV=$!; sleep 2
python3 broker.py --cred A.key --diff B.key --method GET --url http://127.0.0.1:18099/admin --expect 200,403
kill $SRV
```

## Proven on a real programme: Aiven, 2026-12-17

Two real identities, two separate Aiven accounts, both already in the vault. The request is the same for both; only the credential changes.

```
### identity A (av1, project bugcrowdninja-507f) reads its own project
  GET https://api.aiven.io/v1/project/bugcrowdninja-507f/service
  Authorization: aivenv1 [redacted:388]
  status 200 (15 bytes)
  {"services":[]}

### identity B (av2, project bugcrowdninja-c261) reads the same project
  GET https://api.aiven.io/v1/project/bugcrowdninja-507f/service
  Authorization: aivenv1 [redacted:388]
  status 403 (93 bytes)
  {"errors":[{"message":"Not a project member","status":403}],"message":"Not a project member"}

=== DIFFERENTIAL ===
  A: status 200, 15 bytes
  B: status 403, 93 bytes
  verdict: DIFFERS ON STATUS - the same request produced different outcomes for the two identities
  expected 200 then 403: as expected
```

Both identities also list their own projects at `GET /v1/project` (200 each, different `project_name`), which is the allowed row in its simplest form. Nothing was created, modified or deleted on either account: three GETs per identity.

## The credential handoff, and how it was closed

The blocker this rig was built against was that a stored credential could not reach a command-line tool. That is closed by `tools vault write-file`, which copies one stored login value into a private `0600` file in the sandbox without returning the value. The rig reads the file; the value never enters an agent's context or a transcript.

```
tools vault write-file --key password --name "<vault entry>" --return-channel telegram
# -> {"path": "/home/sandbox/.vault/<slug>/password"}   (mode 0600, value never returned)
python3 broker.py --cred "<that path>" --auth 'aivenv1 {token}' --method GET --url https://api.aiven.io/v1/project
```

If the entry has not been allowed for sandbox use, `write-file` returns `sandbox_not_allowed` with an `approval_url`; the user taps once and the retry succeeds. The vault re-checks on every use, so a retry after approval is always safe.

**Marked closed by this route, so nobody re-derives them:**

| route tried or proposed before `write-file` was known | status now |
| --- | --- |
| a vault handle the broker could call without reading | unnecessary, `write-file` already gives a file |
| a supported deliberate-request path in the browser | unnecessary for API-key products |
| a file-drop from the browser into the agent workspace (a blob download was tried and did not land) | unnecessary; `write-file` covers it |
| the user places a credential file by hand | still valid as a fallback, and it is what `write-file` automates |

Two limits remain, both product-specific rather than platform: a product whose only credential is a password on a web login (no API key) still needs the browser for the login, and a session cookie that is HttpOnly cannot be replayed by any of the above.

## Housekeeping

- Delete the credential files when the round ends: `rm -rf /home/sandbox/.vault/<slug>`.
- Never print a credential, never pass one as an argument that lands in a log, and never paste one into a message. The rig reads the file itself.
