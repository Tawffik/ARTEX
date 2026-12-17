---
name: hunter-reasoning
description: "Invoke this skill whenever you are working an authorized target and the next step is a decision rather than a lookup: which target and which surface to open first, how to turn a measurement into one hypothesis, how to kill that hypothesis before it costs a request, how to chain what you found into what you need next, and how to know you are done. It is the reasoning layer over the per-class playbooks and the report skills. It is not a list of techniques."
---

# Hunter reasoning

This file is the thinking between the playbooks: given a target and a measured surface, which request goes out next, and which ideas die before they are sent.

Three parts. The moves, written as instructions you follow while working. The ways it goes wrong, each with a case where it happened to us. The tests, which sit under every instruction: if the record cannot show it, you did not do it. A line with no test was cut before this file was written.

Every move names the practice it comes from. Where the practice is ours, it says so. Where our corpus is silent, it says that too and gives the outside source with its URL.

## The four artefacts

Every test below is read off these four, so they are files, not memory:

1. **SURFACE** - one entry per route or endpoint measured: method, path, the identifier it takes, the status you got, what the response echoed, what the server validated. Recorded negatives included. Shape: `_shared/surface-models/<host>.json` (`zt.surface-model.v1`), the schema used for `www.vinted.com` on 2026-12-17.
2. **HYPOTHESIS** - one line: the constraint it removes, the component, why that component is not the one you already tested, the falsifier, the control, the budget, and the grade.
3. **LOG** - every request sent, with its time, counted against the hypothesis's budget.
4. **CLOSE** - why it ended: falsifier fired, constraint set exhausted, value spent, or not measurable.

Why the discipline is this heavy: `_knowledge/method/COVERAGE.md` section 2. "A coverage statement is only as good as the completeness of the request log. If the run does not record every request it sent, 'not tested' and 'tested and clean' are indistinguishable." The same argument holds for reasoning. If the hypothesis is not written before the request, you cannot tell afterwards whether the request answered it.

## The moves

### M1. Write what the target already told you, before you have an idea

List the endpoints, the parameters, which ones the server validated and how, what each response echoed. A list, not prose, finished before the first hypothesis.

**Why.** `_knowledge/skills/SK-078.md`, step 1. Its purpose is to stop the next hour being spent on a component the surface does not have. The vinted round on 2026-12-17 is the shape: twelve entries, a measured status for each, three negatives recorded rather than dropped, written before any hypothesis.

**Test.** The surface artefact exists, with a status per entry, timestamped before the first request. Every hypothesis names the surface entry it came from. A hypothesis whose entry is not in the surface list was written from memory, not from the target.

### M2. Before the surface, decide whether the target is worth a surface

Two gates, in this order: the owner's numbered rules, then the target's duplicate history in the platform account.

**Why.** `_shared/SELECTION-RULE.md`. Gate G-1 exists because of Klaw, 2026-12-11: a cross-tenant account-creation finding was built, reproduced and written up before anyone opened the platform account, which already held two submissions on the same asset from 2026-12-10, both closed duplicate within four minutes, against a report from March 2024. The finding was real and the surface had been reported comprehensively twenty months earlier. Duplicate records are private to the reporter, so no public search substitutes for reading them.

**Test.** The first artefact for a target is the duplicate-history note, quoting titles, dates and assets from the account's own pages, plus the scope sentence that names the asset. No note, no selected work.

### M3. Open the surface where a value you supply selects data you do not own

Among the entries you listed, the ones where the request carries an identifier and the response is built from it are the ones where a one-request falsifier exists. Rank those first. Not because that class pays, but because that is where a single request can tell you something true.

**Why, and where the corpus is silent.** The corpus has the shape but not the rule. `_knowledge/WEAK-PRIMITIVES.md` WP-3 records a route that answered 200 for another customer's identifier where `current` was refused, and calls it "one bit per identifier". `_knowledge/ACTION-MAP.json` carries `needs_surface` per class, which says what a class needs from a surface, not which entry to open first. The outside sources order phases, not decisions: the OWASP WSTG says to re-prioritize continuously and to avoid treating the guide as a checklist (https://owasp.org/www-project-web-security-testing-guide/latest/3-The_OWASP_Testing_Framework/1-Pentesting_Methodology), and TBHM orders mapping before fuzzing without printing a decision rule (https://github.com/jhaddix/tbhm). So the ordering rule is ours, taken from our own rounds, and it is unproven.

**Test.** The first three hypotheses each name an identifier, the route that consumes it, and which side of the request you control. A hypothesis that names no identifier is a scanning idea, not a hypothesis.

### M4. Turn the observation into one hypothesis: the constraint, the component, and why not the last one

Write three things: the constraint the surface imposes, the component whose interface could remove exactly that constraint, and why that component is not the one you already tested.

**Why.** `_knowledge/skills/SK-078.md`, steps 2 and 3, built from Orange Tsai's account of the GitHub Enterprise chain, where each hop is a component that removed one constraint the previous hop left (https://blog.orange.tw/posts/2017-07-how-i-chained-4-vulnerabilities-on/).

**Test.** The hypothesis record has all three fields, and "why not the last one" names the previous attempt. If the next hypothesis is the same component with a different value, it is a variant of the last attempt and belongs inside the same report, not in the next hypothesis (`_shared/FILING-RULE.md`).

### M5. Write the falsifier and the control before the request, and drop the hypothesis if the control cannot exist

The falsifier is the observation that closes it. The control is the request one variable apart that shows the difference is not ordinary behaviour. If you cannot construct the control, the hypothesis is dropped, and the drop is written down as a measurement of the surface.

**Why.** nuclei's matcher is a falsifier written by the template author, and a template with no matcher matches everything (`_knowledge/method/PROOF-SHAPE.md` section 2, https://github.com/projectdiscovery/nuclei). SK-077 puts the control first in the report for the same reason: a triager who cannot see the difference from ordinary behaviour closes the report.

**Test.** Both are in the hypothesis record, timestamped before the first request of that hypothesis. A hypothesis with no control appears in CLOSE with the reason "no control", not in LOG.

### M6. One request pair per hypothesis, and the budget is part of the answer

A hypothesis is answered by the smallest pair that can answer it: the test and its control. A rig or a sweep is a different instrument with its own budget, and it stops on a 429 rather than retrying.

**Why.** The timing rig, 2026-12-16 (`scripts/zt_timing.py`). It refuses a run over budget, stops the run on a 429, and returns NOT-MEASURED rather than a guess. Rate limiting is correctness there, not politeness: a rig that hammers a target produces a finding the programme will not accept, and a ban you cannot appeal.

**Test.** Requests per hypothesis are counted in LOG against the budget written in the hypothesis. A hypothesis closed with more requests than its budget was badly written, and that is a fact about the hypothesis, not about the target.

### M7. A negative is a measurement. Keep the bit

When the falsifier fires, write what was measured and what it rules out. Not "no". "This route is scoped to the account that owns the object" is a measurement of the target, and the next lane needs it.

**Why.** `_knowledge/WEAK-PRIMITIVES.md` exists for exactly this: WP-1 to WP-8 are eight shapes judged insufficient and kept, because each may be half of a chain. The doctolib round closed with one: the client does not use PKCE, which is a hardening note and not a finding, and it is written down as such (`programmes/doctolib/SURFACE-2026-12-17-OIDC-PKCE.md`).

**Test.** Every closed hypothesis has a CLOSE row stating what was measured and what it rules out. "Not vulnerable" alone fails.

### M8. Connect: the next hypothesis consumes what the last one produced

A chain is not two findings in one report. It is a step where the primitive you hold supplies what the next component needs. Write both sides: the primitive you hold, and the primitive the next step needs.

**Why.** Orange Tsai's chain is the public account. `_knowledge/WEAK-PRIMITIVES.md` is ours: a leak needs a writer, a write needs an address, a stale reference needs a route that revokes or re-keys. The XBOW Crashpad pair (WP-1 and WP-2) is composed in the source and has never been run by us, and the register says so in the cell.

**Test.** Each chain step names the primitive consumed and the primitive needed, and says which one is missing. If the same primitive appears on both sides, it is a variant, not a step.

### M9. Know when you are done: three ways, and only three

1. **The falsifier fired.** Closed with its evidence.
2. **The constraint set is exhausted.** Every surface entry has been run or explained.
3. **The value is spent.** The next request would cost more than the finding can pay, or the thing you need cannot be measured from where you stand.

**Why.** The doctolib round is the third kind: the code never became readable, because the callback consumes it server-side and redirects, and the record says that plainly instead of dressing it up. Klaw is the same rule at target level: real, already reported, and the work spent on it was spent against a duplicate history nobody read.

**Test.** CLOSE names one of the three, with the evidence. A target with no CLOSE row after its round is stalled. A round that ended for a fourth reason has an unexamined failure in it.

## The ways it goes wrong

Each of these happened to us. The tell is what you can see in the artefacts.

### F1. Guessing without measuring

**Case.** A claim that the estate held many provider keys was carried from a conversation into a plan without a check, and it was wrong: the vault was written and never read, and the gateway runs on seven provider rows and no environment keys. The same night, three measurements existed only in conversation and in no file at all.

**Tell.** A claim in the plan with no file, response or command behind it.
**Correction.** M1 and M7. If it is not in the surface or the log, it is not a fact yet.

### F2. Reporting a class instead of a finding

**Case.** Our own corpus. Of 11,206 rows across 442 files, 129 print a request. Of 40 skills carrying a `request` field, 11 were process statements with no request in them. A row that describes a condition is a row no lane can run.

**Tell.** The sentence survives replacing the target with any other target. "Stored XSS in the diagram title" is a finding; "input validation is weak in rich-text fields" is a class.
**Correction.** M4 and M6. The hypothesis names a route and a value, or it is not a hypothesis.

### F3. Calling something proven without a control

**Case.** vinted TRI-107, 2026-12-17. Another member's id answered 403 on the verifications route. Without the second request that would have been called an existence oracle. The non-existent id answered the same 403 with the same body, so the endpoint is scoped and the row closed NOT-PROVEN (`programmes/vinted/SURFACE-2026-12-17-TRI-107.md`).

**Tell.** One request where there should be two, and no control named anywhere in the report.
**Correction.** M5. The control is written before the request, so its absence is visible before the finding is written.

### F4. Splitting one root cause into several reports

**Case.** OKG on HackerOne, one root cause across four reports in twelve days: `#4184635` filed 2026-11-09, `#4221874` and `#4221973` both filed 2026-11-20, all closed duplicate, five reputation points. The second, third and fourth were variants of the first, and the first was the only one that could have been paid (`_shared/FILING-RECORD-2026-12-06.md` rows S-016 to S-018).

**Tell.** A second report whose fix would be the same code change in the same place.
**Correction.** M4's "why not the last one" and `_shared/FILING-RULE.md`: one root cause per report, every variant inside it.

### F5. Chasing a lead past its value

**Case.** Klaw again, from the other side. The finding was real, reproducible and dead on arrival, and the cost was the whole build. The mirror case is the correct stop: the cloudinary C1 pass on 2026-12-16 verified the behaviour against the live programme page and the vendor's own reference, found the second claim was documented design, and closed instead of writing it up.

**Tell.** No written answer to "what would this be worth if it is true, and has anyone already been paid for it".
**Correction.** M2 before the work, M9 during it.

### F6. Presenting a claimed capability as proven

**Case.** SK-077 is the report skill and its grade is CLAIMED: no report written from it has been triaged. `_knowledge/ACTION-MAP.json` records 17 classes, 5 with a request, a falsifier and a disclosed report, and `paid_verified: 0`.

**Tell.** The word "proven", or a capability described as working, with no run and no receipt behind it.
**Correction.** Grade every capability in the file that describes it: `measured`, `CLAIMED`, or `NOT-MEASURED`. A grade is a field, not a footnote.

### F7. Asserting absence from a partial read

**Case.** Twice on 2026-12-16, both mine. A class list was reported as missing entries from a partial read of the harness, and citations were reported missing from a partial read of the primitives register. Both times the full read showed the entries were there.

**Tell.** An absence claim with no full-list read behind it.
**Correction.** Read the whole list or directory before asserting absence, and say which file you read in full. An absence claim is a claim about a file, so name the file.

## Three rounds under pressure

These are from 2026-12-16 and 2026-12-17, on live targets, and two of the three end with the honest answer being "not reportable". That is why they are here: a method that only shows its good days is a brochure.

### 1. pro.doctolib.fr, OIDC, and a close that came from the client and not the code

**M1.** The surface was one OIDC endpoint, with `redirect_uri` validated. The client's own authorisation request, read after signing in as the pro test tenant, carried `client_id=pro-fr-client`, the pro callback as `redirect_uri`, `response_type=code`, `scope openid email`, `state`, `nonce`, `esid`, `ssid`, `max_age` and `ui_locales`. No `code_challenge`, no `code_challenge_method`, and the realm accepted it and issued a code.

**M4.** The obvious hypothesis is "no PKCE, therefore a stolen code can be redeemed". That is a class, and the constraint it names is the wrong one. The tested constraint was "the redirect must be registered". The untested one was "the code is bound to the client that asked for it", and the component that owns it is the token endpoint, not the authorisation endpoint.

**M5.** Falsifier: the token endpoint refuses a client that is not the one that asked for the code, or refuses a redemption with no verifier. Control: the same code redeemed by its own client with its own verifier. Two paced POSTs with a deliberately invalid code, one with no verifier and one with a verifier field added: both answered `401 unauthorized_client`, `Invalid client or Invalid client credentials`, with identical bodies. The client is confidential and the token endpoint authenticates the client before it looks at the code at all.

**M9, third kind.** No second client can redeem the code, so there is no version of this that reaches a triager, and the missing PKCE stays a hardening note. One thing could not be measured and was not dressed up: the code itself never became readable, because the callback consumes it server-side and redirects to `/calendar`.

**What the round taught the method.** SK-078 as written needs a second registered client that knows only the code and the client_id. We do not have one on this target, so the test as written cannot be run. That is a defect in the skill, found by trying to run it, and M5 is where the fix belongs: if the control cannot be constructed, the hypothesis is dropped and the drop is recorded, rather than the request being sent to see what happens.

**M5 check, added after three rounds lost to the same defect:** before selecting a target
whose mechanism needs a client (OAuth/OIDC authorisation, token exchange, PAR, CIBA, any
registered-client flow), check whether a client is discoverable from public bundles first.
If it is not, the target cannot produce a control, and a target that cannot produce a control
is not selected. Discovering this after the map is a round lost.

**Rule, made explicit here so it cannot be read as optional:** any test whose control cannot be constructed is conditional. The hypothesis is dropped and the drop is recorded - never sent 'to see what happens'.

Record: `programmes/doctolib/SURFACE-2026-12-17-OIDC-PKCE.md`, commit `f6c8be65b`.

### 2. vinted TRI-107, and the control that turned a finding into a measurement

**M1 and M3.** Twelve surface entries read in one lease, every status measured inside the loaded page. The identifier route: `GET core.www.vinted.com/api/v2/users/{user_id}` answered 200 with the profile fields, and the verifications route answered 200 for our own id and 403 `{code:106, message_code:access_denied}` for another member's.

**M5.** The hypothesis was an existence oracle: one bit per identifier about whether an account exists. The control was the same request with an id that cannot exist. It answered the same 403 with the same body, so the endpoint is scoped to the account that owns the object and leaks nothing.

**M7.** Three negatives were recorded rather than dropped: `/api/v2/items/{id}` answered 404 on both `www` and `core`, and the upload route answered the same. They are in the surface model, not in a conversation.

**M9, first kind.** The falsifier fired, so the row closed NOT-PROVEN with the evidence, the record and a compliance note. It was the first row ever to reach all nine stages, and both the submission pack and the filing check came back empty, because there was nothing to file.

**What the round taught the method.** The difference between a finding and a measurement was one request, and the one request was the control. Written as a finding, this would have been a report that a triager closes with one line and a reputation cost that outlives the report.

Records: `_shared/surface-models/www.vinted.com.json` (commit `10fbb8a4b`) and `programmes/vinted/SURFACE-2026-12-17-TRI-107.md` (commit `4ff192afb`).

### 3. The timing rig, where the control is the whole product

**M5 and M6 at instrument level.** `scripts/zt_timing.py` (1221 lines, standard library), planted fixtures in `tests/fixtures/timing_lab.py`, 11 tests passing, and four proofs in `_shared/timing-lab/`.

- **race mode** sends the same request N times concurrently and compares against a serial control of the same N. The signal is a state outcome that appears only under concurrency, not a faster response: serial `redeemed_count=1`, concurrent `8`, balance `-700` on a 100-unit coupon.
- **time mode** measures a baseline distribution, then the same query with the delay, and decides on the two distributions. The negative control gave a confidence interval of `-0.001..0.003`, which rules out a 200ms delay, and the alternative arm came back `p=0.34` with no scaling: correctly not proven.
- **The discrimination score is the deliverable.** Twenty runs per mode against the negative control: zero proven, false-positive rate `0.0`. A 429 stops the run. A run over its request budget is refused. If it cannot discriminate at a safe sample size it returns NOT-MEASURED rather than a guess.

**Result.** Both rows are now provable and neither is proven, because nothing has run against a live target yet. The rig is the one place in this estate where a false positive is measurable before a target ever sees a request, and it is why M6 says the budget is part of the answer.

## What this file does not do

- **It is not a technique inventory.** The classes, their requests and their falsifiers live in `_knowledge/method/` and `_knowledge/ACTION-MAP.json`. This file decides which of them is worth a request, and when to stop.
- **It has no end-to-end measured example.** Each of the three rounds exercised part of it. No target has run all nine moves through to a triaged report, so the method is `CLAIMED` as a unit even where its parts are measured.
- **The ordering rule (M3) and the stopping rule (M9) are ours and unproven.** The corpus is silent on both, and the outside sources order phases rather than decisions: the WSTG says to re-prioritize continuously and not to treat the guide as a checklist, and TBHM orders mapping before fuzzing without printing a rule. They are here because they came out of our own rounds, and they are labelled as ours.
- **Nothing checks these tests yet.** The four artefacts are checked by reading. The next thing worth writing is a checker that refuses a CLOSE row naming none of the three reasons, and refuses a hypothesis record whose control is not timestamped before its first request. Until that exists, this file is discipline and not a control.
