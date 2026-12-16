# ADR 0047, reconstructed: a heqk decision (milestone M4, phase 8)

`trace.jsonl` is the decision history of [ADR 0047](../../../adr/0047-heqk-everywhere-on-device-mission-control.md)
(heqk replaces Linux on every platform; Mission Control served by heqk on the device). It was reconstructed with
`python3 -I tools/factory/decisions.py reconstruct --adr 0047 --out docs/factory/decisions/adr-0047` from
`origin/main` at `c61e3577e`, with git and `gh pr view` (read-only). Every event is `provenance: reconstructed` and
names its source commit.

## What it holds, and what it does not

- `decision.opened` at 57fc9d9ef (2026-10-09). Then 3 `decision.revised`: the repository merge (f80006518) and
  the ADR 0064 edits on 2026-11-14 (8f49849dc, bf344d3ae).
- **No `decision.accepted`.** The status line says "Ratified by operator (2026-10-09)", answered in a session. The
  ratifying commit went straight to `main` with no pull request, so there is no merge or review by a person to bind
  an acceptance to (ADR 0088 D2). The trace says so in a `trace.incomplete` event, instead of writing one.
  This is the case ADR 0088's consequences name: a decision made in a conversation leaves no event unless someone
  records it.
- No evidence, alternatives, objections or experiments: the ADR cites documents, not pull requests or traces, and
  no review requested changes. Each is shown as "none recorded", never filled in.

To check it: `python3 -I tools/factory/trace.py validate docs/factory/decisions/adr-0047/trace.jsonl` (valid, one
`incomplete` note), and `python3 -I tools/factory/view.py decision --decision adr:0047 --out /tmp/adr-0047.html`.
