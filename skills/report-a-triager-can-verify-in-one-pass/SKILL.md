---
name: report-a-triager-can-verify-in-one-pass
description: "Invoke this skill when a rig reproduces an observation from a clean state and the falsifier did not fire. Write the report so a triager reproduces it without asking a question: the title names the bug type, the exact route and the impact; the steps run from a clean session with the control beside the test; the falsifier is stated as the check that did not fire; and the coverage says which assets and versions it applies to."
---

**Grade: CLAIMED, and it must not be presented as proven until a report written with it has been triaged by a programme.**
Nothing in this skill has been through a triager. The four platform sources are guidance, not evidence that the skeleton
works; the first real test is a report written from it that comes back triaged rather than parked.
# The skeleton, and why each part is there

1. **Title: type + route + impact.** Bugcrowd's own example is the standard: "Remote File Inclusion in Resume Upload Form
   allows remote code execution" against "RFI Injection found". The title is what a triager routes on.
2. **Target and coverage.** HackerOne is the only platform that asks for this and it is where our reports are weakest:
   which assets, which versions, which configurations. A bug that holds on one tenant and not another is a coverage
   sentence, not a footnote.
3. **Two requests, control first.** The estate's own rule, and no platform guide has it: the test and the request one
   variable apart, both printed, both with responses. Without the control a triager cannot tell the difference from
   ordinary behaviour, and a report they cannot check is a report they close.
4. **Reproduction from a clean session.** Not "as admin", not "with the harness already running".
5. **The falsifier and its result.** What we checked that would have closed it, and that it did not fire. This is what
   separates a measurement from an assertion, and it is ours.
6. **Impact in the programme's words.** Their severity vocabulary, their exclusion list answered line by line.
7. **The evidence, hashed.** The request and response kept, with the hash of the file.

**What the platform guidance adds that we did not have:** the title as a routing decision (Bugcrowd), coverage as a
required section (HackerOne), and CWE next to CVSS (Hacker101).

**What we have that they do not:** the control, the falsifier, the exclusion line, and the root-cause rule in
`_shared/FILING-RULE.md` - one report per root cause with every variant inside it.


## From the chain's schema

| field | value |
| --- | --- |
| `id` | SK-077 |
| `name` | report-a-triager-can-verify-in-one-pass |
| `primitive` | Write the report so a triager reproduces it without asking a question: the title names the bug type, the exact route and the impact; the steps run from a clean session with the control beside the test; the falsifier is stated as the check that did not fire; and the coverage says which assets and versions it applies to. |
| `request` | the report skeleton, in this order: title (type + route + impact), target and coverage, the two requests - control and test - with the response for each, reproduction from a clean session, the falsifier and its result, impact in the programme's own severity vocabulary, the exclusion-list line that says why this is not excluded, and the evidence hashes |
| `class` | report |
| `stages` | [S6] |
| `signal` | a rig reproduces an observation from a clean state and the falsifier did not fire |
| `false_positive` | A report a triager has to ask a question about is a report that gets parked as needs-more-information, and the cost is a week, not a rejection. The other failure is padding: a long record with the control buried in it reads as a scanner dump and gets triaged as one. The test is whether a stranger can run the two requests and see the same difference in one pass. |
| `source` | HackerOne Quality Reports (2025-02-05); Hacker101 writing a report and CVSS; Bugcrowd Docs Reporting a Bug; Intigriti how to write a good report - survey in _knowledge/method/REPORT-WRITING-SURVEY.md |
| `source_url` | https://docs.hackerone.com/en/articles/8475116-quality-reports |
| `read_on` | 2026-12-17 |
| `grade` | CLAIMED |
| `owner` | knowledge layer |
