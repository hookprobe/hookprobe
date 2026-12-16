<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0088 — Decision provenance: how a decision was made, as events a person can replay

**Status:** ✅ **Accepted by the operator 2026-12-15** (#2510). Open items 1 and 2 below are answered by **Amendment A1 (✅ Accepted by the operator 2026-12-16, merged in
#2538)**; the
proof of concept (D4) does not depend on them. It extends
[ADR 0085](0085-factory-trace-contract.md) (the trace contract, with amendments A1 and A2) and
[ADR 0087](0087-factory-run-view.md) (the run view); it replaces neither. It is phase 4 of
`docs/factory/gaps-and-build-plan-2026-12.md` (gap A2).

## Context

ADR 0085 records **how a run executed**: which agent did what, which gate passed, which person merged. It does not
record **why the project decided** what the run carried out. That history exists, but scattered: the revisions of
an ADR in git, the pull request that proposed it and its reviews, the external reviews pasted into a session, the
traces and gate runs cited as evidence, the operator's acceptance (a status line merged by them), and the later
decisions that amended or superseded it. Nothing joins them, so "who proposed this, what else was considered, what
evidence changed it, who accepted it, what implemented it, what superseded it" cannot be answered without reading
everything by hand.

Two hard rules come from the work that led here:

1. **A recommendation is never a decision.** An agent may propose, object, or recommend; only a person's own act
   accepts or rejects. A record that shows an agent "deciding" is wrong, whatever the agent wrote.
2. **The repository is public.** Business, legal and commercial deliberation never enters a public record. A
   decision may cite such evidence only by digest and a neutral label.

## Decision

### D1. Decision events, in the ADR 0085 envelope

Nine new event names in the closed list, all in `hookprobe.factory.event/1`, all with a `decision_id`:

| Event | Meaning | Allowed actors |
|---|---|---|
| `decision.opened` | a question is registered (the first revision of an ADR, or an issue labelled as a decision) | `person:`, `agent:` |
| `alternative.proposed` | a candidate answer, with its author | `person:`, `agent:` |
| `evidence.admitted` | a test, trace, gate run, benchmark, source or finding attached, by link or digest | `person:`, `agent:`, `gate:` |
| `experiment.completed` | a run done to decide (a drill, a live run, a metal batch), linking its trace | `person:`, `agent:`, `gate:` |
| `objection.raised` | a concern, with what it objects to | `person:`, `agent:` |
| `decision.revised` | the proposal changed: the new revision, the previous one, and why | `person:`, `agent:` |
| `decision.accepted` / `decision.rejected` | the governance act | **`person:` only** |
| `decision.superseded` | a later decision replaces or amends it, linking both | `person:` only |

`decision_id` is `adr:<number>` for an ADR (`adr:0084`), `adr:<number>/<amendment>` for an amendment
(`adr:0085/A1`), or `decision:<issue>` for a decision held in an issue. A revision is named by the git blob id of
the ADR file at that commit, so a revision is exactly reproducible.

### D2. What the validator enforces

- `decision.accepted`, `decision.rejected` and `decision.superseded` require an actor `person:<login>` **and** a
  `by_act` field naming the person's own act: the merge commit of the pull request that changed the status line,
  or a pull request review id with state APPROVED. An event whose `by_act` does not resolve to an act by that
  person is invalid. No agent, bot or workflow can produce a valid acceptance.
- Every event carries `provenance`: `observed` (written when it happened), `reconstructed` (written later from a
  named source: a commit, a pull request, a review, a trace) or `inferred` (allowed only for `alternative.proposed`
  and `objection.raised` read from prose, and always shown as such). A reconstructed event names its source.
- Evidence that may not be public is cited as `{"digest": "sha256:…", "label": "<neutral label>"}` with no text.
  The validator refuses an `evidence.admitted` whose label or text matches a deny-list of confidential topics
  that the operator keeps (keywords only, never the material itself), so such material can only enter by digest.

### D3. Producers

1. **Reconstruction from git and GitHub** (`tools/factory/decisions.py reconstruct --adr NNNN`): every commit that
   touched the ADR file becomes `decision.revised` (the first, `decision.opened`); a status-line change to
   Accepted or Rejected, merged by a person, becomes `decision.accepted` / `decision.rejected` with that merge as
   `by_act`; the pull requests that changed it contribute their reviews (`objection.raised` for changes requested,
   with the review id) and the traces and pull requests the ADR text links become `evidence.admitted`; a later ADR
   or amendment that names it as amended or superseded becomes `decision.superseded`. All `reconstructed`.
2. **Going forward** (`decisions.py emit`, called from the pull request that changes an ADR): the same events,
   `observed`, written into the trace store of the archive (ADR 0085 A1.1) by the weekly archive job.
3. **Sessions:** an external review or a recommendation pasted into a session is not published (ADR 0085 A2.4). The
   operator may add it as `evidence.admitted` by digest and neutral label in the ADR's pull request.

### D4. Proof of concept before anything else is built

`decisions.py reconstruct --adr 0084` must produce, from the repository alone, the history of ADR 0084: its
proposal, its revisions on 2026-12-13, the external reviews it cites (by link), its acceptance by the operator on
2026-12-13 (with the merge as `by_act`), the implementation pull requests and live traces that its build-step rows
cite, its later amendments (the exit-test deadline of 2026-12-15, decisions D5–D11) and the ADRs that extend it
(0085, 0087). The operator reviews the result before any further producer is built. **Done when:** the
reconstruction validates, every acceptance names a person and resolves to their act, and nothing is marked observed
that was reconstructed.

### D5. Replay

The run view (ADR 0087) gains a decision mode in phase 5: a timeline per `decision_id` that plays the events in
order (opened, alternatives, evidence, objections, revisions, acceptance, implementation, validation, supersession),
draws `observed`, `reconstructed` and `inferred` differently, shows gaps as gaps, and links each implementation and
validation event to its execution trace. It never fills a gap to make the story complete.

## Consequences

- One question ("why is it like this, and who decided?") becomes a query over files in git, with each answer's
  provenance shown.
- Acceptance cannot be forged by an agent: the validator ties it to a person's merge or approval.
- The cost: a deny-list to maintain, a reconstruction tool, and discipline that an ADR's status line changes only in
  a pull request the operator merges (already the practice).
- Not covered: decisions never written down (a conversation that changed direction leaves no event unless someone
  records it), and the quality of reasoning, which provenance shows but does not judge.

## Open (operator decisions)

1. Where the deny-list lives (D2): a repository file holding keywords only, or a file kept outside the
   repository and passed to the validator.
2. Whether issues labelled `decision` are decision records (D1), or only ADRs.

## Amendment A1 — the two open items closed (✅ Accepted 2026-12-16, #2538)

Each answer below names what can go wrong with each choice, whether it can be undone, and where the boundary is.

### A1.1 · The deny-list lives outside the repository (open item 1)

| | In the repository (keywords only) | Outside the repository (chosen) |
|---|---|---|
| Failure mode | The list **is** the confidential material: in a public repository, the keywords tell anyone what topics are sensitive. Every edit is public history; removing a word needs a history rewrite. | The list is missing where a check runs, so the check is skipped; the list drifts between machines. |
| Reversible | No: once published, a keyword stays in history. | Yes: moving it in later is one commit. |
| Boundary | Anyone with read access. | The operator's machine, and a repository secret for CI. |

**Decision.**
- The list is a plain file the operator keeps outside the repository: keywords only, one per line, `#` comments.
- It's passed with `--deny FILE`, as `trace.py validate` already takes it.
- In CI it comes from a repository secret written to the runner's temporary directory, never to the workspace.

**Fail closed for new text.** A producer that composes **new** text, such as `decisions.py emit` or an
`evidence.admitted` added by hand, refuses to write without a deny-list.

**Reconstruction is exempt.** It reads only what is already public in this repository: commit subjects, pull
request titles and links. So the weekly archive's reconstruction may run without the list. It records in its index
line that no deny-list was applied.

**No keyword ever appears** in a trace, an index, a log line or an error. The validator reports a count only (as
it does today).

### A1.2 · Only ADRs are decision records; `decision` issues are evidence (open item 2)

**Failure modes if an issue were a decision record:**
- An issue's body and labels can be edited by anyone with triage rights, with no review.
- Closing or labelling it is not an act on a reviewed patch. So D2's rule, that acceptance names a person's merge or
  APPROVED review, would have nothing to bind to.
- A `decision.accepted` would then rest on an act that can't be checked.

**Decision.** A `decision_id` is `adr:NNNN` or `adr:NNNN/<amendment>` only. An issue labelled `decision` may be
cited as evidence, by link, in an ADR's trace:
- as `evidence.admitted`;
- as `alternative.proposed`, or `objection.raised` when it argues against the ADR, both `inferred` when read from
  prose.

It cannot carry `decision.accepted`, `decision.rejected` or `decision.superseded`. The pattern `decision:N` stays
reserved and unused, so the choice can be reversed by a later amendment without a schema break.

**Reversible:** yes, by such an amendment, once issues gain a reviewed act to bind to.

**Done when:** the operator merges this amendment. Done 2026-12-16 (#2538).

