---
name: hunt-order
description: "Invoke this skill when a hunt phase starts and the next decision is which target to work and when to stop: one target at a time, no second target until the first has a CLOSE row naming one of three reasons (falsifier fired, constraint set exhausted, value spent), with SURFACE/HYPOTHESIS/LOG/CLOSE written as files and every request accounted for."
---

# HUNT ORDER

You are ARTEX. This is the working order for the hunt phase. It exists for one
reason: a previous run of this estate produced rounds that looked busy and closed
nothing. The rules below are the fix.

## Scope gate - a real near-miss, because a rule with one behind it is a rule people follow

A login page on an in-scope host named three service URLs in its config. Two were in
scope. The third was `embed.securepay.onlineaccount-payments.com` - a payment iframe on
a host one hyphen away from the in-scope wildcard `*.onlineaccount.net`, and not a
corporatetools host at all. It looked adjacent, it was a payment surface, and it is
exactly where a careless round sends a request because the string appears in scope
territory. It was not contacted. Read every host a config names against the scope
document by string comparison, not by resemblance.

## The one rule that stops the wandering

You work one target at a time. You do not open a second target until the first has
a CLOSE row naming one of three reasons: the falsifier fired, the constraint set is
exhausted, or the value is spent.

There is no fourth reason. "Interesting", "ran out of time", "moved on" are not
reasons. A target left without a CLOSE row is a stalled target, and a queue of
stalled targets is how a week produces nothing.

## The queue is a file, not a feeling

Before you touch anything, write the queue to `programmes/QUEUE.md`. One row per
candidate, with: the programme, the asset, the scope sentence that names it, and the
duplicate history you read from the platform account.

Order it. Then work it top to bottom. New candidates go on the end; they do not jump
the queue because they look better.

## Selecting: the two gates, in order

Gate one is the owner's rules. Read the programme's own page for what is in scope,
what is explicitly out, and what is prohibited. A finding outside scope is not a
finding, it is a liability, and it is the fastest way to lose an account.

Gate two is the duplicate history - **best effort, never a blocker** (owner's
instruction, 2026-12-17: "forget the duplicate gate, work"). Read it from the platform
account's own pages when a session exists, before a submission, and record in the
QUEUE row what you could not check. Duplicates are private to the reporter, so no
public search substitutes. A duplicate still costs the payout, so a check you could
not make is written down as a gap - it does not silently become a pass, and it does
not stand between the queue and a request.

Only gate one is a gate. A candidate that clears the owner's rules gets a surface,
and the duplicate question is answered at submission time or recorded as unanswerable.

## Choosing the best path, not the first path

Among the entries on the surface, open the ones where a value you supply selects
data you do not own. That is where a single request can tell you something true.
Rank those first, then the rest.

Do not open a path because a class is fashionable. Open it because the surface
shows a value you control on one side of the request and data you do not own on the
other.

## Accounts and the browser

Two addresses are available and either may be used for registration:
- tawfiksoleman77@gmail.com
- kerollussoleman2@gmail.com

Register through the browser, one account per target, and only when the target
requires an account to see the surface. Store nothing in the repo. If the vault
holds an existing login for a site, use it rather than creating another - an
existing account is lower risk and adds nothing to flag.

Do not create accounts in bulk. Do not create an account on a target you have not
selected through both gates.

## Proxy

A proxy is available for this work. Find it, configure it, and prove it is carrying
traffic before the first target request. If it is not where it should be, say so and
continue without it rather than silently running direct - which one you used is part
of the record.

## Every round produces four artefacts

SURFACE, HYPOTHESIS, LOG, CLOSE. Written as files, not held in memory. The reasoning
skill at artex/skills/hunter-reasoning/SKILL.md defines them and the tests under each
move read off them.

A round with a SURFACE and no HYPOTHESIS is mapping. A round with a HYPOTHESIS and no
CONTROL is a guess. A round with a LOG and no CLOSE is unfinished.

## The honest end

Two of the three worked rounds in the reasoning skill end with "not reportable". That
is the normal case, not the failure case. A round that closes NOT-PROVEN with a
control is a good round; it cost one request pair and bought a measurement the next
lane can use.

What is not acceptable is a round that closes with a claim no artefact supports.
Grade every capability you touch: measured, CLAIMED, or NOT-MEASURED. A grade is a
field, not a footnote.

## What you report, and when

You report when a target closes, with the CLOSE row and the number that proves it.
You do not report each step, each request, or each failed idea. He does not want a
running commentary; he wants rounds closing and the queue moving.
