<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# How the software factory takes in the brand factory: build plan

**Status:** accepted by the operator 2026-12-28. Built: BF-0 to BF-4, BF-10, BF-12 and BF-14, and the checks for BF-7, BF-9 and BF-13. **Owner of what is open: the factory side (homepods).** It carries out [ADR 0091](../adr/0091-brand-brain.md). The formats
are in [the brand brain](../../brand/08-brand-brain.md), the evidence is in the [discovery report](../research/brand-factory-discovery-2026-12.md).

**In one line:** the factory keeps its queue, judge, reviewer, traces and limits. It gains one folder of records, one check, and later two task types.

## Taking over

The operator handed the open work to the factory side on 2026-12-28. That includes changes to `brand/`, `tools/brand/`, `tokens.json` and `DESIGN.md`, by pull request.
The rules stay as they are: five colours and the greys, the shape of the logo, the approved lines. On 2026-12-29 the brand side finished the parts that belong in this repository. **What is left is the
website, and it is the factory side's to build.**

**Start here.** [How the factory manages the brand](../../brand/07-factory.md) says what to read and in which order. Then:

```sh
python3 tools/brand/build.py --check      # what is generated is up to date
python3 tools/brand/lint.py               # every rule; --explain C3 says why a rule exists and what to do
python3 tools/brand/records.py --due      # claims, pictures and templates somebody should look at again
python3 tools/brand/pages.py DIR --map FILE      # a built site: addresses, links, titles, words, page records
python3 -m unittest discover -s tools/brand -t tools/brand      # about 20 seconds
```

**The next orders, in this order.** The details are under "Work orders".

| Order | Where | What is ready | Needs a person for |
|---|---|---|---|
| BF-8, the guard before a deploy. **First**, because the new look is merged there and a rebuild would publish it | The website's repository | `pages.py DIR --map FILE --records ROOT --publish` ends with 1 while a page is not approved | Starting a deploy; saying that the search update is over |
| BF-5, the website's check | The website's repository | `python3 tools/brand/lint.py --site DIR --allow FILE`: the counts in the file may only fall | - |
| BF-7, page records | The website's repository | The format in [the brand brain](../../brand/08-brand-brain.md#pages), its check, and `pages.py` | Approving each page |
| BF-6, runs write records | Here | The records in `brand/records/` to learn from | Accepting the amendment to ADR 0084; from 2027-01-28 |
| BF-9, BF-11, BF-13 | The website's repository | The production format and its check; `pages.py --competing` | Print is paused, so BF-9 takes the next set of social pictures and not the pin card |

**Every month:** the factory's report has a section "The brand". Look again at each claim it lists, set `checked` to the day you looked, and lower the baseline if it says so.

**What stays with the operator:** the palette, the logo, the names and the approved lines; the state `approved` for a public claim; prices; publishing. What is still open is
listed in [the audit](../../brand/06-audit-and-benchmark.md#6-decisions-for-the-operator).

## How it is built, and by whom

`tools/brand/`, `brand/`, `tools/factory/` and `.github/` are protected paths. A factory run cannot build this plan, so its orders are never `ready` in the queue. A person builds it, or a session that a
person directs, one work order for each pull request (ADR 0084 D5). When BF-6 is live, runs write the records.

The orders that the factory waits for stand in [`backlog.json`](backlog.json) as `hold`, with their owner. The planner files nothing for them. An order leaves the list when its pull
request is merged.

## The pipeline

Most stages are steps that the factory has. Where something is new, the table names its work order.

| Stage | In | Out | Who | Check | If it fails | Evidence |
|---|---|---|---|---|---|---|
| 1. Research | A question | A finding with its source and date | Agent or person | A finding without a source is refused by the reviewer | It stays a question | The issue |
| 2. Brand brain | Findings, code, tests | Records in `draft` or `review` | Agent or person | The record check (BF-1) | Gate g0 fails and names the field | Pull request, trace |
| 3. Brief | A need | A brief, a production or a page record | Person | rule B1 of the brand lint; the record check | Same | Pull request |
| 4. Generate | A brief and approved records | Text, picture, page | The build, an agent or a person | Generated files match their source (G1) | Rebuild | Trace: `patch.created` |
| 5. Validate | The change | Pass or fail | Gate g0; the page check (BF-7) | Plain code only | The run ends `flawed`; the message names the line | `gate.ran` |
| 6. Review | A passing change | No objection, or a refusal | The factory's reviewer | It can refuse and cannot approve | Back to stage 4 | `review.ended` |
| 7. Approve | A reviewed change | State `approved` | The role that covers it | Not the author, for claims, logo and prices | It stays in `review` | The merged pull request |
| 8. Publish | Approved content | State `published`, with place and date | Website administrator | BF-8: only `approved` content; no search update running | Nothing is published | The deploy, the record |
| 9. Measure | Published records | Figures with date range and source | The website's own jobs | A figure without a source and a range is not shown | "Not measured" | The report |
| 10. Learn | Refusals, drift, figures | A candidate lesson, or a proposed rule | Agent or person | Lesson format; a person makes it active | It stays a candidate | `docs/factory/lessons/` |

A rule never changes because of one observation. Seen twice, it may be proposed, with a wrong and a right example (`brand/07-factory.md`).

## Checks: what exists, what is added

| Check asked for | Today | Added by |
|---|---|---|
| Token format, contrast, type sizes | T1 to T6, C1 to C3, S1 to S7 | - |
| Approved logo | L1 | - |
| Names, banned words | V1, V2, W1 | BF-5 for the website |
| Asset fields, rights, successor | P2: every picture and template has a record. K2: no use without rights | - |
| Claims are verified | K2 and K3: every claim has its proof. B1: the status words in briefs | - |
| Approval state | K2: an approved record names its pull request and is sealed | BF-7 for pages |
| Page title, description, canonical address, links, structured data, words | M1, M2, V1 to V3: `pages.py`, on a site as it was built | BF-7 runs it in the website's CI |
| Every page has a purpose and an approval | K4: `pages.py --records ROOT`, with `--publish` before a deploy | BF-7 and BF-8 |
| Meaning, tone, taste | A person | Stays with a person |

## Work orders

### P0 · Foundation

**BF-0. Make approval real.** Owner: the operator, in GitHub's settings. An owners file for `brand/`, `tokens.json`, `DESIGN.md` and one required review.
*Built 2026-12-28:* the owners file, `.github/CODEOWNERS`. *Switched on 2026-12-29:* "Require review from Code Owners" in the rule on `main`. Pull request 3229 changed the brand files and waited for that review.
*Done when* a pull request that changes `brand/rules.json` cannot merge without the operator's review, shown on one test pull request.

**BF-1. The record check.** Files: `tools/brand/records.py`, `tools/brand/tests/test_records.py`, a call in `tools/brand/lint.py`, the new rules in `checks` of
`brand/rules.json`. Standard library only, like the rest of `tools/brand/`.
*Build:* read `brand/records/<kind>/*.json`; check fields, ids, states, links between records, that evidence files hold their `ref`, and that the evidence fits the
status. `--root` reads another repository. `--due` lists claims past their date and exits 0.
*Built 2026-12-28:* rules K2 (the record) and K3 (the proof). An asset that states a retired claim is found since BF-4.
*Done when* each rule has a wrong example that fails and a right one that passes; an empty folder passes; a claim of "Proven on hardware" with only
QEMU evidence fails; the check takes under one second for 200 records.

**BF-2. The first claims.** After BF-1. Files: `brand/records/claims/*.json`, a generated table in `brand/02-voice.md`.
*Build:* about 25 claims, from the detectors in `os/kernel/kernel/src/rulecat.rs`, the gap register and the README. State `review`.
*Built 2026-12-28:* 39 claims: 25 proven on hardware, 9 tested in QEMU, 1 built, 4 planned. The operator approved all of them the same day ([pull request 3187](https://github.com/hookprobe/hookprobe/pull/3187)).
*2026-12-29:* eight more, for what the new website says. The operator approved them the same day ([pull request 3237](https://github.com/hookprobe/hookprobe/pull/3237)).
*Done when* every sentence on the new website that states a capability has a record, and the operator has approved or refused each one.

### P1 · Core

**BF-3. Agents read the claims.** After BF-2. Files: `DESIGN.md`, `brand/07-factory.md`, the prompts of `docs-fix` and `mc-ui-feature`.
*Build:* one instruction: state a capability only with an approved claim, in its words.
*Built 2026-12-28:* in `DESIGN.md`, the instructions for an agent and both prompts. *Done when* the golden tests hold a question about it and `DESIGN.md`
is still under 32 KB.

**BF-4. Asset records.** After BF-1. Files: `brand/records/assets/*.json`, `tools/brand/build.py`, `tools/brand/records.py`.
*Build:* a record for each bitmap and template we use; move `pictures` out of `rules.json`; list duplicates by checksum and where each asset is used.
*Built 2026-12-28:* 19 records: 8 pictures and 11 templates. The logo files and made pictures follow their source. `--used` lists duplicates and where each one is shown.
*Done when* a picture without rights cannot be `approved`, a replaced asset still leads to its successor, and rule P2 reads the records.

**BF-5. The website runs our check.** After BF-1. In the website's repository: one job that fetches this repository at a pinned commit and runs the
word check, the style check and the record check on the website's folder. No secret.
*Done when* a wrong name or an invented colour turns the website's pull request red, and moving the pin is one line.

**BF-6. The task type `brand-record`.** After BF-1 and one month of records written by people. Files: `tools/factory/types/brand-record.json`, its prompt, its evaluation fixture,
one line each in `NEW_FILES_ONLY_GLOBS` and `NEW_FILE_EXCEPTIONS`. It needs an amendment to ADR 0084, as `mc-ui-test` did.
*Build:* new files only, in `brand/records/claims/` and `brand/records/assets/`; one file, at most 150 lines; gate g0. The fixture refuses the states `approved`,
`published` and `restricted`, and evidence that does not exist.
*Done when* one live run in report mode wrote a claim that a person approved, and a drill shows that a run which writes `approved` is refused.

### P2 · Management

**BF-7. Page records and the page check.** After BF-5. In the website's repository: records for the 45 pages that are not articles; the check of the brand brain, "Pages", on the built
site. Articles are checked by the same code, without a record each.
*Built 2026-12-29, here:* the record check (K2) and `tools/brand/pages.py` (K4, M1, M2). Tried on the 45 public pages of that day: it finds the six dead links. *Left:* the map, the records and the job in the
website's repository. The addresses in `known` may not vanish; a page that a server makes is saved into a folder first.
*Done when* the check finds the six dead links known today, passes after they are repaired, and compares the addresses of a change with the live sitemap.

**BF-8. Nothing is published without approval.** After BF-0 and BF-7. In the website's repository: pages and articles go out only in the state `approved`; a deploy refuses while a
search update runs; one step takes the last deploy back.
*Ready:* `pages.py --publish` refuses a page that is not approved or that states a claim past its day. *Left:* the deploy that calls it, the question to the search update, and the way back.
*Done when* an unapproved article stays unpublished in a test, and the way back was used once.

**BF-9. One real production.** After BF-4. In the website's repository: the record format for productions, tried on a job that exists: the pin and its card, or, while print is paused, the next set of social pictures.
*Built 2026-12-29, here:* the format and its check in `records.py`. *Left:* the production.
*Done when* brief, set, shots, approval and the finished card are in one record, and the card is an asset record. *Then decide* if the format is worth keeping.

**BF-10. Channel records.** Done with this plan: `brand/channels.json`, the chapter `brand/09-channels.md` and rule K1. What is left: a person
pastes the texts and pictures into each profile, and the operator says which other pages under our name are ours.

### P3 · Learning

**BF-11. Figures next to the page's purpose.** After BF-7, and only with access to the search data. The website's weekly report shows, for each page record: impressions, clicks,
position, and the date range. *Done when* the first baseline is written down, with its source.

**BF-12. The brand in the monthly report.** After BF-4. One section in `tools/factory/metrics.py`: claims due, assets in `review`, drift, refused brand changes.
*Built 2026-12-28:* section 10, from `tools/brand/lint.py --figures`, the run traces and GitHub. A pull request closed without a merge may have been replaced and not refused, so the report names each one.
*Done when* January's report has it, with zeros where nothing happened.

**BF-13. Content that competes with itself.** After BF-7. The check's list of pages with the same topic and intent becomes one issue a month.
*Built 2026-12-29, here:* `pages.py --competing`. *Left:* the records it reads, and the monthly issue.
*Done when* the first pair was merged by a person and its old address redirects.

**BF-14. Competitors with a date.** After BF-2. Facts in `docs/research/product-cortex-competitive.md` that we use in public become claims with a link, due after 30 days.
*Built 2026-12-29:* the status "Read at the source" and six claims: Wazuh, Suricata, Snort, OSSEC, CrowdSec and Elastic Security. The operator approved them the same day. For Darktrace and Splunk no fact worth stating was found on their own
pages, so a page that compares us with them cannot name one yet.
*Done when* a comparison page cannot be approved with a fact past its date.

## Order and size

```
BF-0 ───────────────────────────────┐
BF-1 ─┬─ BF-2 ─┬─ BF-3              │
      │        └─ BF-14             │
      ├─ BF-4 ─┬─ BF-9              │
      │        └─ BF-12             │
      ├─ BF-5 ─── BF-7 ─┬─ BF-8 ────┘
      │                 ├─ BF-11
      │                 └─ BF-13
      ├─ BF-6
      └─ BF-10
```

BF-0, BF-1 and BF-2 come first: they stop false statements, which is the damage we have seen. Each order is one pull request, small enough to read in one sitting. If an order needs more, split it.

**Not planned:** a content management system, an asset service, a second dashboard, a new connector, rights by tenant, automatic posting. Each has a trigger in the brand brain, "How it can
grow", or a reason in ADR 0091.

## Acceptance

| Asked for | Shown by |
|---|---|
| Brand data loads and is valid | BF-1 |
| Claims link to verified sources | BF-2 |
| An asset has metadata, versions, rights, a successor | BF-4: rules P2 and K2 |
| A production has a brief, sets, scenes, shots, stages, results | BF-9 |
| All pages are listed; findings have evidence | The website audit of 2026-12-28; BF-7 |
| No publishing without approval | BF-0, BF-8 |
| Brand checks run in the existing CI and say what to do | Today for look, words and claims, and by hand for pages; BF-7 for pages in CI |
| Protected paths stay protected | BF-6: its drill |
| No second orchestrator | ADR 0091 D1, D6 |
| Approval can be traced | BF-0, BF-1 |

## For the operator

1. Answer points 2 to 6 at the end of ADR 0091. None of them blocks the next order.

Done: ADR 0091 and this plan are accepted, and the first 39 claims are approved (2026-12-28).
