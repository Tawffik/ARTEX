# PLAN - one row per lane

Read this before you work. Write your own row after you work. One row each, no exceptions.
The next action is concrete or it is not a next action. A blocked lane says what it is blocked
on instead of sitting idle. No lane edits another lane's row: disagreements come to main.

| lane | owner | what it is for | state | next concrete action | touched |
|---|---|---|---|---|---|
| hunt | hunt task agent | targets: map, hypothesis, control, CLOSE row | task 34 started by the autopilot 00:50:22Z, blocked on the free-tier pool (429, keys paused, retry 03:09:58) | watch task 34 to its CLOSE row; do not start a second round while it is live | 2026-12-17T03:11Z |
| corpus | corpus lane | the attack table, skills and rigs that a round uses | 26 zt skills + hunt-order + hunter-reasoning seeded and visible; no-sweep limit added to hunt-order today | confirm every seeded skill is visible to the planner/worker/pentest roles after the last seed, and record the count | 2026-12-17T03:11Z |
| blog | blog lane | writing up what the estate learns, without disclosing an unremediated target | batch 1 live: 3 method posts, RSS feed at /writing/feed.xml, manifest guard in writing/check_manifest.py; browser publishing works, one commit per directory | batch 2: build the timing rig as a public lab tool under labs/, then the post that explains it, then the autonomous-round trace; three posts per batch, live URL checked before reporting | 2026-12-17T03:18Z |
| keys | keys lane | provider keys, the gateway, and the seeded pool | seeder fixed (per-provider failure recorded, run continues); CI proof step now mints the gateway's unified key and answers a real model call | watch the next CI run for the proof step's printed model name; if google/cerebras/mistral have no platform rows, that is a code change on our side | 2026-12-17T03:11Z |
| harness | harness lane | the loop itself: autopilot, link, wakes, and the proof that a round starts with no human | autopilot merged and proven (round started 28s after the artefact with no inbound message); estate link built (gate -> paced recon -> artefact -> queue) | point the link's arrival source at the private radar store, which is not on this box; until then it reads the scope sources that are | 2026-12-17T03:11Z |
| deep-chain | deep-chain task agent | one component deeper than a published writeup on a target we already work | round 1 CLOSED 2026-12-17: the CVE-2026-8821 fix (Playbooks PR 2297, ed88cd7f) is conditional, not universal. Under the default role scheme `channel_user` holds `manage_private_channel_members`, so the new ChannelManageMembers check passes for exactly the actor the CVE names, and the run owner field still reaches AddUser with the bot's authority; Mattermost's own regression test has to remove that permission from `channel_user` before it can observe the fix. Source-grounded, live test not yet run. Evidence: bounty-targets issue 53 | live-confirm on `bugcrowd-tawfik-2026.cloud.mattermost.com` (needs a vault-filled browser session for a plain-member account): create a private channel, have a plain member create a run in it with `owner_user_id` of a non-member, then read the channel member list as admin; rewrite this row with the verdict | 2026-12-17T03:31Z |
| custom-code | custom-code task agent | a bug in the target's own application code, not a framework class and not a scanner-shaped finding | frontend-wp-corptools-plugin v2.138.0 mapped on www.corporatetools.com: 9 admin-ajax actions, 1 REST route (vueforms/v1/get_cookie), the full client config; three hypotheses closed with evidence - the server ignores the client skipCaptchaVerification flag, get_cookie answers only for names it already knows, clientIP is the real visitor IP and does not follow X-Forwarded-For; 0 findings so far | read process_application upload handling end to end, then a page that mounts the full CheckoutForm, then the iam, quickpay and legal-api apps; a real application submission needs his OK first because it writes an ATS record | 2026-12-17T03:26Z |

## The rules, short

1. Read before working, write after working, one row each.
2. The next action is concrete or it is not a next action.
3. A blocked lane says what it is blocked on; it does not sit idle and it does not look busy.
4. No lane edits another lane's row. Disagreements come to main.
5. Nothing downstream of a finding belongs to the hunt lane: a round ends at the CLOSE row with its evidence.
