<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0090 — The brand factory: brand work runs inside the software factory

**Status:** ✅ **Accepted by the operator 2026-12-28, for production use** (proposed 2026-12-27). It extends
[ADR 0084](0084-software-factory-and-lessons.md) (the software factory) and replaces nothing. The acceptance covers how
brand work runs (D1 to D7). The brand itself (palette, logo, lines, names) has its own status in
[`brand/`](../../brand/README.md), and each of its open decisions stays with the operator (D7).

## Context

HookProbe needs brand work that repeats: the same colours, type, logo, names and claims in the product, the
documents, the pictures and the website, checked by a machine, with a record of who asked for what and who approved it.

The question: is that a second factory, or a capability of the one we have?

### What exists (checked in this repository on 2026-12-27)

| Area | What exists | Where | State | Gap |
|---|---|---|---|---|
| Logo | One original lockup and emblem; five cut files with checksums | `assets/hookprobe-logo.svg`, `brand/logo/`, `brand/assets.json` | Verified | The favicon is unchanged |
| Colour | Mission Control: cyan `#00B4FF`, canvas `#0A0A0F`, green `#00FF9D`, amber `#ffaa00`, red `#FF6B6B` | `os/mission-control/src/styles/global.css` | Verified | 194 hard-coded colours in 12 files |
| Type | System sans stack and JetBrains Mono, named in CSS; no font file is shipped | `global.css` (`--hp-font`, `--hp-font-mono`) | Verified | Fonts for the website are an open decision |
| Tokens | W3C Design Tokens 2025.10, three tiers, 24 component recipes | `tokens.json` | Verified; values proposed | Mission Control did not load them then. It does since 2026-12-28 (#3091) |
| Themes | Mission Control is dark only (`color-scheme: dark`). The tokens define dark and light, 94 roles each | `global.css`, `tokens.json` | Verified | No light theme in the product; no high-contrast theme |
| Components | Astro 7 and SolidJS 1.9, own components, one icon file, no component library | `os/mission-control/src/components/` | Verified | Recipes exist as tokens, not as code |
| Guidelines | `DESIGN.md` and six chapters, tables generated from `tokens.json` and `brand/rules.json` | `DESIGN.md`, `brand/` | Verified; proposed | Operator approval |
| Agent instructions | Project guide with a "Brand rules" section; 11 role files | `CLAUDE.md`, `.claude/agents/` | Verified | None: `DESIGN.md` is what an agent reads |
| Design integration | None in the repository: no MCP configuration, no design-tool file, no mention of a design tool | (absent) | Verified absent | See the next table |
| Automated checks | Brand lint and its tests in gate g0; a contrast spec in the UI suite | `tools/brand/`, `tools/ci/gates.sh`, `os/mission-control/tests/ui/specs/visual-a.mjs` | Verified | No picture comparison anywhere |
| Website | Not in this repository | (not found) | Not reachable | Its source and owner are unknown to this record |

### What the tools can do (tested on the operator's workstation on 2026-12-27)

The design tool found is **FigCraft 0.21.0**, a desktop design application with a command line that runs without a
window. It is not Figma. No design connector is linked to the agent session; the connector directory offers Figma
and Canva connectors, neither connected and neither used.

| Capability | Tool | Works? | Limits | How we use it |
|---|---|---|---|---|
| Read design files | FigCraft `info`, `convert` | Yes: tested | Local files only | Read what a designer hands back |
| Read design variables | FigCraft `info` | Yes: counts tested (118) | Values not read back in this test | Compare with `tokens.json` |
| Read components | FigCraft | Not tested | No component file exists yet | Later |
| Export assets | FigCraft `convert` to SVG and PNG | Yes: tested | Not on CI runners | Preview pictures; not a gate |
| Create or update design files | FigCraft `run` with a script | Yes: tested | One direction | `brand/dist/figcraft-variables.json`, `brand/dist/figcraft-library.json` |
| Read design documentation | `DESIGN.md`, `brand/` | Yes | None | The agent's first read |
| Access GitHub | `gh`, the factory workflows | Yes | Protected paths need a person | Unchanged |
| Inspect the website | A browser | Read only | No source access | Findings 17 to 19 in `brand/06-audit-and-benchmark.md` |
| Generate brand assets | `tools/brand/build.py` | Yes: tested | Two kinds of picture today | Briefs in `brand/briefs/` |
| Validate assets | `tools/brand/lint.py` | Yes: tested | No picture comparison | Gate g0 |
| Open pull requests | The factory (`propose` job); a person's session | Yes | A run never merges brand files | Unchanged |

FigCraft can also serve the Model Context Protocol. That mode is **not configured and was not tested**: it needs a
setting in the application that only the operator changes, and nothing here requires it.

## Options

**A. Inside the software factory.** The brand is data in this repository. Its build and its lint are steps of gate
g0. Brand work enters as an issue or a brief and moves through the same claim, run, judge, review and merge as any
other change.

**B. A separate brand factory.** Its own repository, runner, agent loop and approval record.

| Question | A: inside | B: separate |
|---|---|---|
| Security | No new boundary. The brand files are protected paths: no run can change them | A second set of tokens, secrets and permissions to guard |
| Operations | One queue, one kill switch (`FACTORY_AGENTS`), one readiness check | Two of each |
| Maintenance | About 2,000 lines of standard-library Python and its tests | The same code plus an orchestrator, a trace store and CI |
| Data ownership | `tokens.json` and `brand/rules.json`, in git, owned by the operator | The same data, copied or fetched across a boundary |
| Versioning | Git history; every made picture names the hash of its tokens and its brief | A release scheme of its own, to keep in step with the product's |
| Failure | A brand check fails gate g0 and stops a merge, visibly | Drift between two systems, found late |
| Rollback | Revert a commit | Revert in two places, in order |

None of the reasons that would justify B holds today. Brand releases are not independent of the product: the
tokens are meant to ship inside Mission Control. The permission boundary is the same: the operator approves both.
The design tool keeps no state that the repository lacks. The factory has no limit that brand work meets.

## Decision

### D1. One factory

Brand work is a capability of the software factory (option A). There is no second orchestrator, queue, trace store
or agent roster. The roster stays at 11 (ADR 0013).

### D2. One source, one direction

`tokens.json` and `brand/rules.json` are the only places a brand value or word is edited. Everything else is made
from them by `tools/brand/build.py`: CSS, logo files, tables, pictures, and the script that fills the design tool's
variables. A design made in the design tool comes back as a proposal: a pull request that changes the source. The
design tool is never a second place to edit a token.

### D3. A brief says what; the build decides how

A picture is asked for with a brief: a small JSON file in `brand/briefs/` that holds the words, the parts and the
request it answers. It holds no colour, font or position. The build renders each brief in both themes into
`brand/dist/made/`. Two kinds exist: `social-card` and `diagram`. A new kind is a change to
`tools/brand/make.py`, reviewed by a person.

An agent therefore writes about ten lines to make a picture, and the result cannot be off-brand in colour or type.

### D4. The brand is protected; the factory pays down drift

`brand/`, `tokens.json`, `DESIGN.md` and `tools/brand/` are protected paths (`tools/ci/heal/protected-paths.txt`).
No factory or heal run can change them, so no run can pass by loosening a rule. A run brings the rest of the
repository into line with the brand, through the task types that already exist:

- `docs-fix` and `cleanup` for a wrong name or a banned word in `docs/`;
- `mc-ui-fix` for a hard-coded colour or a wrong word in Mission Control.

`python3 tools/brand/lint.py --drift` lists that work, one line per item, and `--next` writes the next pieces as issues. A
person files an item and labels it, as for any factory run. No new task type is added now.

### D5. Checks

Gate g0 runs the brand lint. This record adds four rules:

| Rule | Fails when |
|---|---|
| **T5** | A role exists in one theme and not in the other |
| **P1** | A brand picture holds something that runs, loads from outside or moves |
| **B1** | A brief is malformed, too long for its layout, or asks for a look; or a made picture has no brief |
| **W1** | Mission Control source gains a wrong name or a banned word. The count per file may fall and never rise |

**Added 2026-12-28.** Rules C3, N1 and P2. Every rule is written once, in `checks` of `brand/rules.json`, with the reason, the
exception and, where it judges written work, a wrong and a right example that the tests run. A test also checks that
`DESIGN.md` still answers a fixed list of questions. No model takes part in any check.

A picture made from a brief is compared byte for byte with the committed one (rule G1), so a token change that
alters a picture shows up in the pull request as a changed file for a person to look at. That is the only picture
comparison today.

### D6. The record

Nothing new is stored. Each item the brand work must track already has a home:

| To track | Where it is |
|---|---|
| The request | The GitHub issue, or the `request` field of the brief |
| The version of the brand used | Git commit; `tokensSha256` and `briefSha256` inside every made picture |
| The design source | The brief; a design-tool file attached to the pull request when there is one |
| What was made | The files of the pull request |
| Who did it | The factory trace (`run.claimed`, `patch.created`; ADR 0085), or the commit author |
| Check results | `gate.ran` events; the CI run of the pull request |
| Review and approval | `human.approved` and `human.merged` events; the pull request |
| Lessons | `docs/factory/lessons/` (ADR 0084 D6) |

### D7. Who approves

Unchanged from `brand/05-governance.md`. An agent may propose anything and approve nothing. The palette, the logo,
the brand line, names, fonts and every statement about the licence are the operator's. A run never merges a change
to a brand file, because it cannot make one (D4).

## How the work moves

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../brand/dist/made/brand-factory-dark.svg">
  <img src="../../brand/dist/made/brand-factory-light.svg" alt="The operator files an issue or a brief in GitHub. The software factory claims it and an AI agent writes the change. The brand factory builds and checks from the same source and fills the design tool. Gate g0 judges the patch, a person reviews the pull request, and the existing release gates publish it." width="1160">
</picture>

This picture is itself made from [`brand/briefs/brand-factory.json`](../../brand/briefs/brand-factory.json).

1. **Request.** A person files an issue, or writes a brief.
2. **Context.** The agent reads `DESIGN.md`; the project guide tells it to.
3. **Design.** When a designer is involved, they work in the design tool on variables filled from the tokens.
4. **Make.** The agent or the person changes text, code or a brief. The build makes the rest.
5. **Check.** Gate g0: brand lint, its tests, the path guard.
6. **Review.** A person reviews the pull request. Brand decisions go to the operator.
7. **Release.** The existing release gates. Nothing here publishes by itself.
8. **Learn.** A lesson, reviewed by a person, in the lesson store.

## Failure modes

| What goes wrong | What happens |
|---|---|
| A token is changed to a colour that fails contrast | Rule C1 or C2 fails gate g0 |
| Someone edits a generated file by hand | Rule G1 fails |
| A run tries to change a brand file | The path guard refuses the patch |
| The design tool is missing or changes its commands | Nothing in CI depends on it; the variables script stops working until fixed |
| A brief is valid but the picture looks wrong | The check cannot see this. A person looks at the picture in the pull request |
| The brand lint has a bug that blocks every merge | Revert the lint change; the two g0 steps are two lines in `tools/ci/gates.sh` |

## Migration and rollback

Nothing moves. The work is additive: one module, four rules, two briefs, one generated script. To withdraw it,
revert the commit that adds it. To withdraw the whole brand gate, remove its two steps from `tools/ci/gates.sh` and
its four lines from the protected paths, by a person's pull request.

## What is built, and what is not

**Built and tested** (`tools/brand/tests/`): the renderer for both kinds of brief, rules T5, P1, B1 and
W1, the drift report, the design-tool script. **Tested by hand on one workstation:** the script makes a design
file with 118 variables, and the made pictures render to PNG, in FigCraft 0.21.0.

**Tried once with a fresh agent** (2026-12-27): given `DESIGN.md`, the governance chapter and the list of brief fields, and
no example, it wrote a social card and a four-node diagram. Both passed rule B1 and the word check at the first attempt and
rendered. It also found a fault: labels drawn in capitals turned `QSecBit` into a spelling the rules ban. The renderer now
draws words as written.

**Not built:**

- Filing drift as issues automatically. `--next` writes them; a person files them.
- Measuring the reviewer against people's decisions. There are too few brand runs to compare.
- A comparison of rendered pictures of the website, Mission Control and a diagram. No tool for it runs in CI.
- Removing the colour literals left in Mission Control. It loads the tokens since 2026-12-28; rule D1 stops new debt and
  the drift report counts what is left.
- A high-contrast theme.
- A gate on the 73 wrong words in 35 documents. They are reported, not checked.
- Briefs for the other templates: web page, slides, one-pager. Those are HTML pages in `brand/templates/`, laid out by hand.
- Anything for the website, whose source this record could not reach.
- A register that gives each capability its claim status. The statuses are defined; which one a capability has is
  still looked up by hand, and a diagram has no field for it.

**Not tested:** the design tool's connection to an agent, its import of other formats, and reading variable values
back from a design file.

### Since the proposal

- `docs-fix` and `cleanup` runs are judged on brand words too: the `brand` check of their evaluation fixture (#3073).
- One document item went through the whole factory: #3026, merged as #3030.
- Mission Control loads the brand tokens (#3091), and rule N1 refuses a `--hp-*` name that has no value (#3099).
- The `mc-ui-fix` prompt tells the agent where colours, sizes and names come from (#3121).
- **Baseline.** A run cannot lower `tools/brand/baseline.json` (protected). The person who merges a run that paid drift
  down lowers it afterwards with `python3 tools/brand/lint.py --update-baseline`; the pull request says so, and `--drift`
  lists every entry that is above its count.
- **Not yet run:** a Mission Control item from the drift report. #3097 is filed for it.

## Open for the operator

1. ~~Accept or reject this record.~~ Accepted 2026-12-28.
2. ~~Say where the website's source is, and whether it joins this repository's checks.~~ It has its own private repository and
   runs our check from a pinned commit (ADR 0091 D3).
3. ~~Decide whether an agent may drive the design tool directly.~~ No. The generated file is enough.
4. ~~Decide when the word check starts to gate all of `docs/`.~~ It does since #3135, for every document we write.
5. Decide what wins where a label is set in capitals and holds a name such as heqk or QSecBit. The pictures keep the
   name; Mission Control's label style has the same question. Still open; proposed: the name keeps its spelling.
6. ~~Decide whether a factory run may write briefs.~~ No: `brand/` stays protected, and new work enters through a new type (ADR 0091 D6).

## Evidence

- `python3 tools/brand/lint.py`: 0 findings. `python3 tools/brand/lint.py --drift`: 194 colours in 12 files, 3 words
  in 2 interface files, 73 words in 35 documents.
- `python3 -m unittest discover -s tools/brand/tests -t tools/brand`: 38 tests pass on Python 3.9 and 3.12.
- The design-tool commands and their results are listed in the pull request that proposes this record.
