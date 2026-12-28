<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0091 — The brand brain: claims, assets, productions and pages as reviewed records

**Status:** ✅ **Accepted by the operator 2026-12-28.** The acceptance covers D1 to D10 and the
six points under "Decided by the operator". It extends [ADR 0090](0090-brand-factory.md) (the brand factory) and
[ADR 0084](0084-software-factory-and-lessons.md) (the software factory). It replaces nothing.

The evidence is in the [discovery report](../research/brand-factory-discovery-2026-12.md), the record formats in
[The brand brain](../../brand/08-brand-brain.md) and the work in the [build plan](../factory/brand-factory-plan.md).

## Context

The operator asked on 2026-12-28 for one governed system that knows what the company is, what its products really do,
which assets are approved, how creative work is made and how the website is run. The software factory shall take it in.

ADR 0090 gave the brand its rules: colours, type, words, logo files, pictures made from briefs, and 28 checks in gate g0.
Four things it does not know:

1. **What is true.** The claim words exist (`brand/rules.json`, `claims`). Which capability has which status is looked up by hand.
2. **What we own.** Five logo files are listed. Other pictures, video, sound and print work have no owner, licence or state.
3. **How creative work is made.** There is no record of a production, its brief, its shots or its result.
4. **What we publish.** The website has 350 pages in its sitemap. Nothing links a page to the claims it makes.

The cost of the first gap is known. The website and some of its articles gave a speed figure that no test supports, and
more than half of the articles describe the product that HookProbe OS replaced.

## Decision

### D1. The brain is files in git

The brand brain is the set of sources that we have, plus one new folder of records: `brand/records/`. One JSON file is one
record. The existing sources keep their place and their job:

| Question | Source |
|---|---|
| How does it look? | `tokens.json` |
| What do we call it, and how do we say it? | `brand/rules.json` |
| What must an agent read first? | `DESIGN.md` |
| What is true, what do we own, where do we speak? | `brand/records/` (new) |

There is no database, no content management system, no asset service and no new connector. Git gives the version, the
author, the date, the reason and the way back.

### D2. Who may read it decides where it lives

This repository is public. The website's repository is private.

| Record | Lives in | Why |
|---|---|---|
| Claim | Here | Its evidence is here, and anyone may check it |
| Asset that is approved for public use | Here | The product and the documents use it |
| Channel | Here | Our public channels are public |
| Page | The website's repository | It changes in the same pull request as the page |
| Production; asset that is a draft or shows a person | The website's repository | Budgets, names, places and consent are private |
| Search and visitor figures | The website's own database | They are measurements, not decisions |
| Design drafts | The design tool | A draft becomes a fact only by pull request (ADR 0090 D2) |

A budget, a person's name, a location, a contract or a search figure never enters this repository, a factory trace included.

### D3. One format, one check, two repositories

The formats and the check live here, in `tools/brand/`. The website's repository runs them from a pinned commit of this
one. That needs no secret, because this repository is public, and moving the pin is a pull request there. The rules are never copied.

### D4. A claim is a sentence with evidence

A claim record holds the approved sentence, its status in the words of `brand/rules.json`, the evidence and the date of
the last check. The check refuses a claim whose evidence file is missing, and a claim of "Proven on hardware" without a
record of a hardware run. A page, a production or a picture names the claims it uses by their id. When a claim is retired, the
check lists everything that still uses it.

### D5. A run proposes; a person approves

Every record has a state: `draft`, `review`, `approved`, `published`, `archived`; or `rejected`, `restricted`,
`superseded`. A factory run may write `draft` and `review`, and nothing else. The state `approved` names the pull request in which a person
approved it. An approved file is never changed in place: a new version is a new record, and the old one points to it.

### D6. New work enters through new task types, one at a time

No existing task type may write a record: `brand/` is a protected path, and it stays one. Two types are proposed:

- **`brand-record`**, in this repository: new files only (the mechanism of ADR 0084 A2), in `brand/records/`, state `draft` or `review`.
- **`site-page`**, in the website's repository, later: one page, judged by the page check. Whether the factory runs there is
  point 3 below.

Each type starts with one run in report mode, as `mc-ui-test` did. The queue, the reviewer, the traces, the caps and the kill switch are the
ones we have.

### D7. Three modules, one brain

Assets, productions and pages have their own record and their own lifecycle. They share the ids, the states, the approval
and the check. None of them is a service, and any of them can be dropped without touching the others.

### D8. No brand screen in Mission Control

Mission Control ships inside every customer's device. Our own campaigns and pages have no place there. The state of the
brand goes to two places that exist: the factory's monthly report, and the private admin console of the website.

### D9. Publishing is a separate act

A merge approves. It does not publish. Publishing to the website, a store or a social channel is done by a person, or by a
job that a person has started for exactly that content. For pages that a search engine has ranked, nothing changes while a Google core
update runs or in the 14 days after it.

### D10. The checks need no model

A model may write a draft and may raise an objection. Every check that can stop a merge is plain code. The drafts can come from
any model that the factory's gateway accepts.

## The eleven questions

| Question | Answer |
|---|---|
| 1. Integrated into the software factory? | Yes (ADR 0090 D1). Nothing found since argues against it |
| 2. What is shared? | Ids, states, approval, the check, claims, tokens, rules, traces, lessons |
| 3. What is its own module? | Assets, productions, pages (D7) |
| 4. What belongs in git? | Every decision: rules, claims, records, briefs, page texts |
| 5. What belongs in the design tool? | Drafts and working files. Values flow to it, never back by themselves |
| 6. What needs a file store? | Masters over 5 MB: raw photos, video, sound. The record keeps the checksum and the place |
| 7. What needs a database? | Only what the website has in one now: articles, the posting queue, search measurements |
| 8. How do they synchronize? | By a pinned commit, one way: here, then the website, then the design tool |
| 9. Who wins in a conflict? | The approved record. For facts about the product, the code and its tests win over any text |
| 10. How are permissions enforced? | Protected paths for runs; an owners file for people, and a rule on GitHub that a person still has to switch on |
| 11. How can it grow? | More records, then an index file, then a service, each only when its trigger in the brand brain is met |

## Alternatives

| Option | Why not now |
|---|---|
| A digital asset management product | It costs money and a second permission system, for 46 files. The record format can be exported to one later |
| A content management system | The site is code and has an article editor. A second editor would be a second source |
| One large JSON file for all records | Two people could not add records at the same time, and a run could not be limited to new files |
| A separate brand repository | The claims would be parted from the evidence that proves them (ADR 0090, option B) |
| The design tool as the source | It holds shapes, not evidence, and it does not run in CI |

## Consequences

- **Better:** a claim can be traced to its proof and to every page that repeats it. An asset has a licence before it is used.
- **Cost:** about 25 claims (39 on the first day, one for each capability that the new website states) to write and check again every 90 days. One more check in gate g0, which must stay under five seconds.
- **Risk:** records that nobody uses. **Test:** if on 2027-03-31 no published page names a claim record, this decision is withdrawn
  and the claims go back to one table.
- **To withdraw:** delete `brand/records/` and its check. Tokens, rules and pictures do not depend on them.

## Decided by the operator

Settled on 2026-12-28. Points 2, 3, 4 and 6 are as recommended; point 5 follows the handover of the same day.

1. This record, D1 to D10.
2. **Approval on GitHub.** `.github/CODEOWNERS` names who reviews `brand/`, `tools/brand/`, `tokens.json` and `DESIGN.md`. It asks for the review; it cannot require it.
   A person with admin rights still has to switch on "Require review from Code Owners" in the rule on `main`. For the website: a deploy that only the operator can start.
3. **The website's repository.** The factory runs only the checks there (D3). Task types come after the check has judged ten pages well.
4. **Large masters** go to the storage that holds the website's backups, with the checksum in the record.
5. **Roles.** The operator is the brand administrator. The factory side (homepods) owns the open work orders, reviews and merges. Publishing stays with the operator.
   Nobody approves their own work: what one account writes, the other approves.
6. **The kernel's name** is `heqk`, in lower case, as `brand/rules.json` says.
