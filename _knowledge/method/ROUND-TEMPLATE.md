# The shape of a good round

Taken from the MCP round of 2026-12-17, the first round in this estate that closed on its falsifier
instead of on a budget.

1. **The falsifier is written before the first request**, in the claim row, in the form "X answers Y".
   A round without it is a budget looking for a reason.
2. **One control, and it is the server's own refusal elsewhere.** The MCP round's control was `GET /`
   answering 401: it proved the server refuses unauthenticated requests at all, so a different answer on
   the test route would be a real difference and not a server-wide wall.
3. **Three requests, not eight.** Control, test, and at most one arm that establishes the contrast.
   The MCP round spent exactly three and closed.
4. **Nothing is invoked to find out whether it can be.** The test used a deliberately nonexistent name,
   so the answer distinguished authorisation from existence without touching anyone's data.
5. **The close names the falsifier that fired**, in one line, and the reason is one of the four: falsifier
   fired, constraint set exhausted, value spent, no control constructible.
6. **The result is written back into the row it tested.** A round that does not write back leaves the
   table exactly as strong as it was.

## When two targets are equal, take the one whose decisive probe needs no credential

The Aiven pick of 2026-12-17: two candidates, equal value, and the one chosen was the one whose decisive
probe is an unauthenticated request. Access is the largest bucket of gaps in this estate (3 of 9), so a
target that can be closed without an account is worth more per hour than a better target that cannot be
started.

## A claim that starts from an advisory carries what the diff assumes

The Mattermost lesson of 2026-12-17: read the diff, then ask what the diff assumes. A claim citing a CVE,
an advisory or a vendor fix carries an `ASSUMES:` line naming the assumption the fix rests on - the role
scheme it checks against, the configuration it presumes, the path it does not cover. A claim that cites an
advisory without it is refused.

## The duplicate question, before the first request

Folded in from the deleted `scripts/build-knowledge-index.py` (its six methods, M1-M6, are the rest of
this file; this was the one it carried that the template did not). The post-mortem over the nine reports
found four causes and each has a check that costs no requests:

- **Crowded class** - read the class's public history before the first request.
- **Root cause already paid** - the programme's paid set, read at claim time. The `DUPE:` line.
- **Self-duplicate** - one claim per root cause per target. Two of six were this, and it is free to avoid.
- **Wrong asset** - is this the thing the programme pays for, before the work starts.
- **Documented by design** - read the target's own published API document before calling an endpoint a finding.

Depth and ownership are not what escapes a duplicate. All four landed on taken ground. What decides it is
whether someone else could already hold this and what they would have been paid.

## Every plan block carries a lens and a way to prove it

Required from 2026-12-17 onward, by the writer that renders plan blocks (`scripts/zt_plan.py` in the hunt
estate) and by the ledger built from them (`_knowledge/PATTERN-LEDGER.md`):

```
lens: L-04
provable by: rig
```

- `lens` names one lens from `_knowledge/lenses/INDEX.json` (L-01 to L-07). A block without it leaves the
  queue with the field named as missing.
- `provable by` is `rig` or `differential`, nothing else. A block that names neither is missing the field.
- A plan written before these fields existed is not re-tested with `--all`: every row would drop for the
  missing fields rather than be tested.

A ledger row does not move until a round writes a plan carrying a lens and produces a verdict. The lens is
what makes the ledger able to say a pattern was seen again; the verdict is what makes it say whether it held.
