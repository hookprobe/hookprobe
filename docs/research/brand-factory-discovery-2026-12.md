<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Brand factory: what exists, what is missing (2026-12-28)

Phase 0 of the operator's request of 2026-12-28. It feeds [ADR 0091](../adr/0091-brand-brain.md) and the
[build plan](../factory/brand-factory-plan.md). Basis: `main` at `6917951c3`, the live website on the same day, and the tools that were connected to
one working session.

Each finding is marked **F** (fact, seen in a file or a command), **M** (measured), **A** (assumption) or **R** (recommendation). The website's source is in a private
repository. Its findings are kept there; this page repeats only what any visitor can see.

## Executive assessment

The brand rules are built and in force. The knowledge about facts, files, productions and pages is not.

| Domain | State | In one line |
|---|---|---|
| Visual identity and voice | Implemented | One source, 28 checks in gate g0, two themes, generated logo files |
| Factory integration | Implemented for text and Mission Control | Five task types; brand drift goes in as issues |
| Product truth | Partly | Status words are defined; no register says which capability has which |
| Asset management | Partly | Five logo files with checksums; two pictures on a looked-at list; nothing else has rights or a state |
| Creative production | Missing | No record of any production |
| Website and search | Partly | Technically healthy. More than half of the articles describe the old product |
| Governance | Partly | Rules are written; for people, GitHub enforces only that checks pass |

## Capability matrix

| Capability | Existing tool | Permission seen | Use today | Gap |
|---|---|---|---|---|
| Brand specifications | `tokens.json`, `brand/rules.json`, `DESIGN.md` | Read, write by pull request | Every build | No claims register |
| Visual design | FigCraft 0.21.0, a desktop application. **Not Figma** | Local files | Filled by a generated script | One direction only; it cannot report approval |
| Asset storage | Git | Read, write | 46 media files, 24 MB, traces not counted | No place for large masters |
| Asset versioning | Git; checksums for logos and bitmaps | - | Rules L1 and P2 | No version link between assets |
| Creative production | Briefs for two kinds of picture | - | Two briefs | No productions, sets or shots |
| Website source | Private repository | Read, write by pull request | Its own checks for the admin console only | No brand check runs there |
| Website publishing | The website's own server | None from here | Runs without this factory | No approval step that this factory can see |
| SEO analysis | With the website | None from here | See the private record | Not joined to a page's purpose |
| Search Console, analytics | With the website | **None in this session** | Not verified | No figure can be quoted here |
| Social publishing | With the website | **None in this session** | Not verified | Ownership of each channel is not recorded |
| Approval workflows | Pull requests; the factory's reviewer | See below | Every change | Not enforced for people |
| CI and quality checks | Gate g0 to g6, `ci-ok` | Read | Every pull request | No check for claims, assets or pages |

**Connected to the session:** published pages, documents, meeting notes, certified data queries, agent fleets, scheduled tasks and charts. **Not connected:** Figma,
Canva, Google Search Console, Google Analytics, Bing Webmaster Tools, any social account. (F)

## Findings

### Duplicated or conflicting

| | Finding | Resolution |
|---|---|---|
| D1 | The request names `branding/DESIGN.md`, `branding/tokens.json` and `branding/CLAUDE.md`. All three exist elsewhere: `DESIGN.md`, `tokens.json`, and the section "Brand rules" in `CLAUDE.md` (F) | Keep ours. A second folder would be a second source |
| D2 | The request writes the kernel's name in capitals; `brand/rules.json` forbids that (F) | Keep `heqk`. The operator can change the rule |
| D3 | Facts for articles are written by hand in several places on the website's side, and they differ from this repository (F) | One claims register, read by both |
| D4 | `brand/assets.json` lists generated logos; `pictures` in `brand/rules.json` lists bitmaps (F) | One asset record format for both (work order BF-4) |

### Governance and security

| | Finding | Evidence |
|---|---|---|
| G1 | The rule on `main` requires the check `ci-ok` and no review. There is no owners file (F) | The repository's branch rules, read 2026-12-28 |
| G2 | None of the last 30 merged pull requests has a recorded review (M) | The pull request list, read 2026-12-28 |
| G3 | How the website's repository is governed (F) | In the private record |
| G4 | Factory runs cannot touch brand files: they are protected paths (F) | `tools/ci/heal/protected-paths.txt` |
| G5 | No secret is needed for any check planned here (F) | ADR 0091 D3 |

G1 and G2 mean that "approved" is a habit for people, and a control only for runs. (R) Fix that first; every later stage relies on it.

### Website, seen from outside

350 addresses in the sitemap were read once on 2026-12-28. (M)

| Check | Result |
|---|---|
| Answer | All 350 answer 200 (two only at the second try, because the reading was too fast) |
| Address | Every page names its own canonical address; HTTP, `www` and a missing final slash each redirect once |
| Unknown address | Answers 404, as it should |
| Titles and descriptions | None missing, none doubled. 115 titles are over 60 characters, 137 descriptions over 160 |
| Main heading | 12 pages do not have exactly one |
| Structured data | Present on every page and readable. Not checked against schema.org |
| Pictures | 2,230, all with a text alternative attribute. Its wording was not judged |
| Links | 359 further addresses tested: 6 dead. One of them is linked from 305 pages |
| Reach | 87 pages in the sitemap have no link from another page in it |
| Speed, in the lab | Largest paint 0.7 to 1.6 s, layout shift 0, on a simulated phone with a slow line; five pages, three runs each |
| Speed, for real visitors | Not measured. It needs Google's field data |
| Content | 178 of the 305 articles name a part of the product that HookProbe OS replaced |

Rankings, clicks, visits and conversions: **no data in this session**, so no statement.

A Google core update, "January 2027 core update", has been running since 2026-12-16 (Google's public status page, read 2026-12-28). Changes to ranked pages wait until 14 days
after it ends.

## Deliverables

| # | Deliverable | State | Where |
|---|---|---|---|
| 1 | Discovery report | New | This page |
| 2 | Architecture decision | Proposed | ADR 0091 |
| 3 | Brand brain | Proposed | `brand/08-brand-brain.md` |
| 4 | Brand specification | Exists, verified | `DESIGN.md` |
| 5 | Design tokens, three levels | Exists, verified | `tokens.json` |
| 6 | Operating instructions for agents | Exists, verified | "Brand rules" in `CLAUDE.md`; `brand/07-factory.md` |
| 7 | Voice and messaging | Exists, verified | `brand/01-strategy.md`, `brand/02-voice.md` |
| 8 | Product truth and claims register | Proposed | Format in the brand brain; work orders BF-1, BF-2 |
| 9 | Asset schema and lifecycle | Proposed | Brand brain; BF-4 |
| 10 | Production and set schema | Proposed | Brand brain; BF-9 |
| 11 | Website inventory and search audit | New | Private repository; summary above |
| 12 | Keyword and content strategy | Blocked: no search data here | Topic groups only, private repository |
| 13 | Governance and permissions | Proposed | Brand brain, "Roles"; ADR 0091, question 2 for the operator |
| 14 | Integration plan | Proposed | `docs/factory/brand-factory-plan.md` |
| 15 | Automated checks | Exists for look and words; proposed for records and pages | `tools/brand/lint.py`; BF-1, BF-7 |
| 16 | Mission Control proposal | Proposed: no screen there | ADR 0091 D8 |
| 17 | Backlog | Proposed | The plan; `docs/factory/backlog.json` |
| 18 | Decision records | Proposed | ADR 0091 |
| 19 | Test evidence | This page; more with each work order | - |
| 20 | Operating documentation | Exists for today's factory | `brand/05-governance.md`, `brand/07-factory.md` |

## Evidence register

| Conclusion | Evidence | Confidence |
|---|---|---|
| The brand rules are in force | `python3 tools/brand/lint.py`: 0 findings on `6917951c3`; `tools/ci/gates.sh`, `gate_g0` | High |
| No task type can write a record | `tools/factory/types/*.json`; `tools/ci/heal/protected-paths.txt` | High |
| The planner takes one feature type | `FEATURE_TYPES` in `tools/factory/plan.py` | High |
| Approval is not enforced for people | Branch rules and pull request list, read through GitHub's interface | High |
| The design tool cannot be a source of approval | ADR 0090, "What the tools can do" | High for 0.21.0 |
| The website is technically sound | One reading of 350 pages and 359 links | High for that day |
| More than half of the articles are about the old product | A word search for three old names over 305 articles | Medium: a name can also appear as history |
| Search demand and competition | None | No statement |
| Integrations of the website work | Not tested: their credentials are on its server | Unknown |
