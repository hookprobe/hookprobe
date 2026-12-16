<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0087 — Factory run view: a self-contained page per trace, outside Mission Control

**Status:** ✅ **Accepted by the operator 2026-12-15** (proposed 2026-12-14; V0 and V1 live, a page published with
each run since trace 0004). **Amendment A1 (below): ✅ Accepted by the operator 2026-12-16** (merged in #2538), widening the scope to what phases 5a
and 5b built. **Scope of acceptance:** execution replay of one run. Decision replay (proposal,
alternatives, evidence, objections, revisions, a person's acceptance) and a cross-run history are outside it
(gaps A2, A5, A6 in `docs/factory/gaps-and-build-plan-2026-12.md`). It decides the question
[ADR 0085](0085-factory-trace-contract.md) D10 left open ("where the live view lives") and follows the operator's
order of 2026-12-13: traceability first, the view only once real traces exist. Three existed when this was
written; eight are committed now (traces 0001–0008 in `docs/factory/traces/`). It extends ADR 0085 and [ADR 0084](0084-software-factory-and-lessons.md); it
replaces neither.

## Context

Every factory and heal run now leaves a validated, hash-chained trace (ADR 0085 T1, T3), published as a run
artifact for 90 days, with its head digest in the run's record. Reading one today means `trace.py validate`, `head`,
`lessons` and raw JSON. A person reviewing a factory draft PR, or deciding whether to promote a lesson, needs to
see the run instead: which job did what, in what order, what the model was given and sent, which checks judged
which patch, where the run stopped, and what was never captured.

**What constrains where the view can live, checked:**

- **Mission Control is the product.** It is served by heqk on the device (ADR 0047) and its stack is locked
  (ADR 0001). The factory is a development tool for this repository; ADR 0084 D10 keeps the in-product Cortex
  (Ring 2) out of it. Putting the factory view in Mission Control would ship development tooling to every device.
- **No graph store exists.** The ADR 0011 store was removed with the Linux tier (ADR 0085, "what the reviews got
  wrong"). A view that needs a server or a database would create one before its queries are known.
- **Artifacts arrive per job.** GitHub Actions makes an artifact downloadable when the job that uploaded it ends.
  A run's trace is therefore observable job by job while it runs, never event by event. Anything sold as more
  "live" than that would be animation of guesses, which ADR 0085 D8 forbids.
- **Traces are public.** The repository is public, and so are its run artifacts (ADR 0085 D3). A page built from a
  trace discloses nothing the trace does not.

## Decision

### D1 · One page per trace, generated, self-contained
`tools/factory/view.py render TRACE` writes one HTML file: inline CSS and JavaScript, the trace embedded as data,
**no network request of any kind** (a content security policy forbids it), no dependency outside the Python
standard library. It opens from disk, from a downloaded artifact, or attached to a PR comment, on any machine,
offline. It is a build output, never committed.

### D2 · What the page shows
- A header: kind, type, work item, trace id, head digest (the same one the run's record states), end state,
  complete or incomplete (with the reasons), validation result.
- One lane per job in pipeline order, on a time axis: job spans from `job.started` to `job.ended`, events marked
  by status in shape and text as well as colour.
- Lineage: the patch digest from `patch.created` and every check, review and PR that names it, highlighted
  together.
- A detail panel per event: actor and model, credential scope, inputs and outputs by digest and role, causation,
  attributes; lessons given; cost with its status.
- Replay: play, pause, step and speed, revealing events in recorded order. Reduced-motion users get stepping only.

### D3 · Honesty in the view (ADR 0085 D8 applied to pixels)
- A `not_recorded` step is drawn hollow and labelled "not recorded", never as activity. A reconstructed trace
  carries a banner.
- An invalid trace still renders, under a banner listing each problem; it is never silently shown as good.
- In watch mode (D4), a job that has not ended is shown as running from its GitHub start time, with no events.
- The page states what it was generated from and that it made no network request.

### D4 · "Live" means job by job
`view.py watch RUN_ID` polls the run read-only (`gh run view`, `gh run download`), merges each finished job's
trace as it appears, and re-renders the page, which refreshes itself while the run is in progress. When the run
ends it renders the final merged trace. It never writes to GitHub.

### D5 · Across runs: an index page
`view.py index DIR` lists every valid trace under a directory (for example the directory
`metrics.py report --fetch` filled) with kind, type, work item, start, end state, completeness and head digest, and
links to each run's page. This is the cross-run view until a store exists.

### D6 · Not decided here
- **Publishing the page from the workflows.** Adding `view.html` to the `factory-trace` and `heal-trace` artifacts
  changes protected workflow files (ADR 0084 D2) and is a separate reviewed PR, once the page has been used by hand.
  It adds no permission and no secret.
- **A hosted view** (GitHub Pages or other) and **a graph store**: not until a question arises that one-page-per-run
  and the index cannot answer. Either adds a write path and a place traces outlive their 90 days, which is ADR 0085
  Open 1.
- **Mission Control.** Not a home for the factory view (Context). If the product ever shows its own update or
  self-heal history to operators, that is a product decision under ADR 0047, with its own data, not this page.

## Build order

| Step | What | Done when |
|---|---|---|
| V0 🟡 built 2026-12-14 (render and index checked in a headless browser on the three committed traces; `watch` tested against a fake `gh`, then followed live run 49339145274 to its end: the final page holds the published trace's head digest and no refresh; the intermediate renders were not inspected) | `view.py render`, `index`, `watch`; tests (escaping, no external resource, honesty banners, a fake `gh` for watch) | the three committed traces render; an operator opens one and reads a run from it |
| V1 ✅ seen live 2026-12-14: run 49339145274 (issue #2426 → PR #2428) published `view.html` beside a complete 40-event trace; the page states the head digest the record comment gives (`docs/factory/traces/0004-issue-2426.jsonl`) | The record jobs add `view.html` to the published trace artifact (protected-file PR) | a live run's artifact holds its page, and its head digest matches the record |
| V2 | Reconsider a hosted view or store only on a question V0–V1 cannot answer | — |

## Consequences

- **+** A run can be read and replayed by anyone with the artifact, offline, with no service to run or secure.
- **+** Mission Control stays the product; no development tooling ships to devices.
- **+** The view cannot show more than the trace holds, so it inherits the trace's honesty and its tamper evidence
  (the head digest is on the page).
- **−** "Live" is job-granular, and only while someone runs `watch`.
- **−** No cross-run query beyond the index; traces still expire after 90 days unless committed.

## Amendment A1 — the explorer, decision replay and links both ways (✅ Accepted 2026-12-16, #2538)

**Why.** The acceptance above covers one run's replay; it puts decision replay and cross-run history outside its
scope (gaps A5, A6). Phases 5a and 5b built both (#2534, #2535, merged 2026-12-16), so the code now does more than
this ADR decides. This amendment records what was built, so the ADR and the implementation say the same thing.

**A1.1 · The explorer replaces D5's index.** `view.py index DIR...` reads several directories (the archive and the
committed traces) and lists every valid trace of any run kind (factory, heal, ci, metal, release, session,
decision). Columns: kind, workflow or type, correlation, subject (commits, pull request), outcome, start, events,
provenance mix, complete, head. Client-side filters (kind, outcome, month, and a text filter on pull request, issue
or commit) are inline JavaScript with no external resource (D1 unchanged). Invalid traces are listed apart with
their problems; `append.jsonl` and `signed.jsonl` are listed as fragments of a run, never as runs.

**A1.2 · Decision mode (ADR 0088 D5).** `view.py decision --decision adr:NNNN` renders one decision as a timeline
(opened, alternatives, evidence, objections, revisions, acceptance with its `by_act`, supersession). Observed,
reconstructed and inferred events are drawn with distinct borders **and** a text label (D3: never colour alone);
a gap is shown as a gap ("who accepted: not recorded", "none recorded"). Below it, the pull requests the decision
names, with their lineage labels (`trace.py lineage --decision`).

**A1.3 · Links both ways.** A run page whose pull request a decision names shows "Decisions naming this change";
the decision page links to each run page that exists in the same output. Rendered without decision traces, the
line says "not looked up" rather than "none".

**A1.4 · Unchanged.** One self-contained page per trace (D1), honesty in the view (D3), job-granular "live" (D4),
and no hosted service (V2 still open). The explorer cannot show more than the traces hold.

**Done when** (met on the committed traces, 2026-12-16): from ADR 0084's page a reader reaches an implementing
run's page and back, checked in a headless browser. Seen live when the explorer is rendered over the first weekly
archive (gap A3).

