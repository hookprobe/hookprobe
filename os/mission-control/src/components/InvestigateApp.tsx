/**
 * InvestigateApp — Investigate (§5, AEGIS): "everything becomes a story".
 *
 * Spec: docs/architecture/MissionControl.md §5 — the differentiator. Incident Queue + Incident Story +
 * Why AEGIS decided this (confidence · evidence · model) + ATT&CK context + Attack Timeline +
 * Process Tree + Executive Report + the Evidence Graph explorer, all drilled from the real
 * evidence graph.
 *
 * WIRED to the device's real read API (heqk `http.rs`) via `store/investigateLive.ts`:
 *   - Queue:          `GET /api/incidents` (+ `/api/stream` deltas).
 *   - Detail:         `GET /api/incidents/:id` — the why/confidence/evidence/model/related_events envelope.
 *   - Timeline:       `GET /api/incidents/:id/timeline` — the ts-ordered incident-story narrative.
 *   - Process tree:   `GET /api/incidents/:id/processes` — the host-layer `spawned_by` walk.
 *   - Reports:        `GET /api/reports` (list) + `GET /api/reports/:id` (the executive report that
 *                      cites raw evidence) — the evidence-chain terminus.
 *   - Evidence graph:  `GET /api/evidence/graph?node=` (the "everything clickable" drill-down, any
 *                      node id) + `GET /api/evidence/stats` (retention/size visibility).
 * `model: null` renders honestly as "No AI planner run" (never a fabricated model name) — see
 * `store/investigateLive.ts`'s doc comment for the full list of what the real envelopes do NOT
 * (yet) carry: alternative hypotheses, a per-incident threat-intel panel, and a proposed
 * remediation plan. Those sections render an honest "not available yet" state instead of the old
 * mock's fabricated content.
 */

import { type Component, For, Show, createSignal, createEffect, createMemo, onMount } from 'solid-js';
import LiveState from './LiveState';
import ProposalPanel from './ProposalPanel';
import { HOLD_MEANS, NO_HOLD_IPV6, promptAndRun } from '../store/actions';
import { confidencePct } from '../store/explain';
import { needsReview, statusText } from '../store/review';
import { setCopilotOpen, substrate } from '../store/mock';
import { healthChecked } from '../store/health';
import { cap } from '../store/capabilities';
import { CAMERA, sampleWhen } from '../store/sampleClock';
/** heqk lists at most 32 reports (`/api/reports` clamps `limit` to 32 = MAX_INCIDENTS, newest activity first) and
 *  does not say when it cut the list, so a full page is shown as capped (AB-10). */
const DEVICE_REPORT_CAP = 32;
type Tone = 'green' | 'amber' | 'red' | 'blue' | 'purple' | 'cyan' | 'orange' | 'grey';
import { formatTime, formatBytes, mitreName, mitreLabel, mitreTactic, type ProcessTreeNode } from '../store/api';
import AppShell from './AppShell';
import { incidentHref, traceHref } from '../store/routes';
import { sourceText, standIn } from '../store/sourceName';
import { incidentRowSource, incidentSource } from '../store/deviceNames';
import { devices, devicesFollow, readDevices } from '../store/obsLive';
import { detections, refetchDetections } from '../store/detectLive';
import Answer from './Answer';
import {
  startInvestigateLive, incidents, queueStatus, queueError, queueKnown, acknowledge,
  detail, detailStatus, detailError, fetchIncidentDetail, mitreForRelatedEvents,
  timelineEvents, timelineStatus, timelineError, fetchIncidentTimeline,
  processRoots, processCount, processStatus, processError, fetchIncidentProcessTree,
  reports, reportsStatus, reportsError, fetchReportDetail, syncReportForIncident,
  reportDetail, reportDetailStatus, reportDetailError,
  graphNodeQuery, graphResult, graphStatus, graphError, exploreEvidenceNode,
  evidenceStats, evidenceStatsStatus, evidenceStatsError,
  type RelatedMitre,
} from '../store/investigateLive';

function toneVar(t: Tone): string {
  return {
    green: 'var(--hp-color-status-ok-border)', amber: 'var(--hp-color-status-attention-border)', red: 'var(--hp-red)',
    blue: 'var(--hp-cyan)', cyan: 'var(--hp-cyan)', purple: 'var(--hp-purple)',
    orange: 'var(--hp-orange)', grey: 'var(--hp-grey)',
  }[t];
}

/** `attack_path` nodes carry no severity — a coarse, honest tone by node TYPE: the device's word (`Device`, `Threat`, …), or a timeline kind. */
function nodeTone(type: string): Tone {
  switch (type) {
    case 'inc': return 'purple';
    case 'det': case 'Threat': return 'amber';
    case 'dev': case 'Device': return 'blue';
    case 'ioc': return 'red';
    default: return 'grey';
  }
}

const Panel: Component<{ ctx: string; title: string; children: any }> = (p) => (
  <section class="hp-terminal inv-panel">
    <div class="hp-terminal-bar">
      <span class="l0-label">{p.title}</span>
    </div>
    <div class="hp-terminal-body inv-panel-body">{p.children}</div>
  </section>
);

/** `ProcessTreeNode` recursive renderer — `incident_process_tree`'s `spawned_by` walk. */
const ProcessTreeItem: Component<{ node: ProcessTreeNode; depth: number }> = (p) => (
  <li class="inv-proc-node" style={{ 'padding-left': `${p.depth * 16}px` }}>
    <button class="inv-proc-row" onClick={() => void exploreEvidenceNode(p.node.id)} title="Drill into evidence graph">
      <span class="inv-proc-pid">pid {p.node.pid}</span>
      <span class="inv-proc-name">{p.node.name}</span>
      <span class="inv-proc-cmd">{p.node.cmdline}</span>
      <span class="inv-proc-time">{formatTime(p.node.ts)}</span>
    </button>
    <Show when={p.node.children.length > 0}>
      <ul class="inv-proc-children">
        <For each={p.node.children}>{(c) => <ProcessTreeItem node={c} depth={p.depth + 1} />}</For>
      </ul>
    </Show>
  </li>
);

const InvestigateApp: Component = () => {
  const [actMsg, setActMsg] = createSignal('');
  const [selectedId, setSelectedId] = createSignal<string | null>(null);
  const [relatedMitre, setRelatedMitre] = createSignal<RelatedMitre[]>([]);
  const [graphInput, setGraphInput] = createSignal('');

  // The queue filter. '' is every priority. It narrows the rows only, never the selection.
  const [priority, setPriority] = createSignal('');
  const [find, setFind] = createSignal('');
  const PRIORITY_ORDER = ['Critical', 'High', 'Medium', 'Low'];
  /** The priorities in the queue, and the chosen one even when it has none left, so its button stays to show it is on. */
  const priorities = () => ['', ...[...new Set([...incidents().map((i) => i.priority), priority()])]
    .filter((p) => p !== '')
    .sort((a, b) => PRIORITY_ORDER.indexOf(a) - PRIORITY_ORDER.indexOf(b))];
  const countOf = (p: string) => incidents().filter((i) => p === '' || i.priority === p).length;
  const shown = () => {
    const text = find().trim().toLowerCase();
    return incidents().filter((i) => (priority() === '' || i.priority === priority())
      && [i.title, i.device_ip, who(i)].some((v) => v.toLowerCase().includes(text)));
  };

  onMount(() => {
    startInvestigateLive();
    void readDevices();
  });

  // The queue says which device an incident is about, by the rule of the incident page (`incidentSource`). That takes the
  // times of its detections and the device list. The detections are read when the queue has incidents and again when it has
  // changed: every new detection changes a title, which holds their number. The device list follows in the same way.
  const queueKey = createMemo(() => incidents().map((i) => `${i.id} ${i.title}`).join('\n'));
  createEffect(() => { if (queueKey()) void refetchDetections(); });
  devicesFollow(queueKey, () => queueStatus() === 'live');
  const who = (i: { device_ip: string; title: string }) => incidentRowSource(devices(), detections(), i).text;
  /** The opened incident has its number of detections as a field of its own (`evidence`), as on the incident page. */
  const whoOpen = (d: { device_ip: string; explanation: { evidence: number } }) =>
    incidentSource(devices(), d.device_ip, detections().filter((x) => x.src_ip === d.device_ip).map((x) => x.ts), d.explanation.evidence).text;

  // Auto-select the first (newest) incident once the queue loads, if nothing is selected yet.
  createEffect(() => {
    const rows = incidents();
    if (rows.length > 0 && selectedId() === null) {
      setSelectedId(rows[0].id);
    }
  });

  // Fetch every per-incident envelope whenever the selection changes: the why/confidence detail,
  // the ts-ordered timeline, the host process tree, the incident's own evidence subgraph (seeds the
  // graph explorer), and this incident's executive report if one has been generated.
  createEffect(() => {
    const id = selectedId();
    if (!id) return;
    void fetchIncidentDetail(id);
    void fetchIncidentTimeline(id);
    void fetchIncidentProcessTree(id);
    void exploreEvidenceNode(id);
    void syncReportForIncident(id);
  });

  // Best-effort MITRE cross-reference once the detail envelope lands.
  createEffect(() => {
    const d = detail();
    if (d) {
      void mitreForRelatedEvents(d.explanation.related_events).then((m) => { if (detail() === d) setRelatedMitre(m); });
    } else {
      setRelatedMitre([]);
    }
  });

  function select(id: string) {
    setActMsg('');              // what was done to one incident says nothing about the next
    setSelectedId(id);
  }

  function submitGraphQuery(e: Event) {
    e.preventDefault();
    void exploreEvidenceNode(graphInput() || selectedId() || '');
  }

  const sample = () => healthChecked() && !substrate();
  /** The reports and the evidence graph belong to the whole device, so they are there without an incident too. */
  const everywhere = () => (
    <>
      {/* Reports — GET /api/reports, the full list across every incident (browse any report). */}
      <section class="hp-terminal inv-plan">
        <div class="hp-terminal-bar">
          <span class="l0-label">All reports</span>
        </div>
        <div class="hp-terminal-body inv-plan-body">
          <Show when={reportsStatus() !== 'loading'} fallback={<LiveState kind="loading" label="Loading reports…" />}>
            <Show when={reportsStatus() !== 'error'} fallback={<LiveState kind="error" label="Report list unavailable" reason={reportsError() ?? undefined} />}>
              <Show when={reports().length > 0} fallback={<LiveState kind="empty" label="No executive reports generated yet on this device" />}>
                <ul class="inv-reports-list">
                  <For each={reports()}>
                    {(r) => (
                      <li>
                        <button
                          class={`inv-report-row${r.incident_id === selectedId() ? ' inv-report-row--active' : ''}`}
                          onClick={() => { select(r.incident_id); void fetchReportDetail(r.id); }}
                        >
                          <span class="inv-q-time">{formatTime(r.ts)}</span>
                          <span class="inv-q-title">{r.title}</span>
                          <span class="inv-q-meta">{r.incident_id}</span>
                        </button>
                      </li>
                    )}
                  </For>
                </ul>
                <Show when={reports().length >= DEVICE_REPORT_CAP}>
                  <p class="pcard-note" role="note">Showing the {DEVICE_REPORT_CAP} most recently active incidents, the most this device lists. Older ones are not shown here.</p>
                </Show>
              </Show>
            </Show>
          </Show>
        </div>
      </section>

      {/* Evidence Graph explorer — GET /api/evidence/graph?node= + GET /api/evidence/stats:
          "everything clickable" — drill into ANY node id from anywhere in the UI. */}
      <section class="hp-terminal inv-plan">
        <div class="hp-terminal-bar">
          <span class="l0-label">Evidence graph</span>
        </div>
        <div class="hp-terminal-body inv-plan-body">
          <form class="inv-graph-form" onSubmit={submitGraphQuery}>
            <input
              class="inv-graph-input"
              type="text"
              placeholder="node id (e.g. inc:…, det:…, dev:…, proc:…)"
              value={graphInput()}
              onInput={(e) => setGraphInput(e.currentTarget.value)}
            />
            <button type="submit" class="inv-modify">Explore</button>
          </form>

          <Show when={graphStatus() !== 'loading'} fallback={<LiveState kind="loading" label="Loading subgraph…" />}>
            <Show when={graphStatus() !== 'error'} fallback={<LiveState kind="error" label="Node not found or unavailable" reason={graphError() ?? undefined} />}>
              {(() => {
                const g = graphResult();
                if (!g) return <LiveState kind="empty" label="No node explored yet" />;
                return (
                  <>
                    <div class="inv-intel-row"><span class="inv-intel-label">Nodes / edges</span><span class="inv-intel-val">{g.node_count} / {g.edge_count}</span></div>
                    <ul class="inv-graph-nodes">
                      <For each={g.nodes}>
                        {(n) => (
                          <li>
                            {/* The route has nothing for a connection, so that one opens its traffic. */}
                            <Show when={n.id.startsWith('conn:')} fallback={
                              <button class="inv-node-chip" onClick={() => void exploreEvidenceNode(n.id)}>
                                <span class="inv-tactic-id">{n.type}</span> {sourceText(n.label || n.id)}
                              </button>
                            }>
                              <a class="inv-node-chip" href={traceHref({ dst: n.id.slice(5).replace(/:0$/, '') })}><span class="inv-tactic-id">{n.type}</span> {n.label}</a>
                            </Show>
                          </li>
                        )}
                      </For>
                    </ul>
                  </>
                );
              })()}
            </Show>
          </Show>

          <div class="inv-hyp-label" style={{ 'margin-top': 'var(--hp-space-12)' }}>Retention &amp; storage</div>
          <Show when={evidenceStatsStatus() !== 'loading'} fallback={<LiveState kind="loading" label="Loading evidence stats…" />}>
            <Show when={evidenceStatsStatus() !== 'error'} fallback={<LiveState kind="error" label="Evidence stats unavailable" reason={evidenceStatsError() ?? undefined} />}>
              {(() => {
                const s = evidenceStats();
                if (!s) return <LiveState kind="empty" label="No evidence stats yet" />;
                return (
                  <ul class="inv-intel">
                    <li class="inv-intel-row"><span class="inv-intel-label">DB size</span><span class="inv-intel-val">{formatBytes(s.db_size_bytes)}</span></li>
                    <li class="inv-intel-row"><span class="inv-intel-label">Total edges</span><span class="inv-intel-val">{s.total_edges}</span></li>
                    <li class="inv-intel-row"><span class="inv-intel-label">Incidents / reports</span><span class="inv-intel-val">{s.nodes.incidents ?? 0} / {s.nodes.reports ?? 0}</span></li>
                    <li class="inv-intel-row">
                      <span class="inv-intel-label">Last prune</span>
                      <span class="inv-intel-val">{s.last_prune ? formatTime(s.last_prune.ts) : 'never'}</span>
                    </li>
                  </ul>
                );
              })()}
            </Show>
          </Show>
        </div>
      </section>
    </>
  );
  return (
    <AppShell path="/investigate/queue">

      <main class="dash-main">
        <div class="pro-head">
          <div>
            <h1 class="pro-title">Investigate</h1>
            <p class="pro-sub">Every alert becomes an explained story{sample() ? ' · sample data' : ''}</p>
          </div>
          <button class="hp-btn" onClick={() => setCopilotOpen(true)}>Ask Copilot</button>
        </div>

        <div class="inv-layout">

          {/* Incident queue — real GET /api/incidents + /api/stream deltas */}
          <aside class="inv-queue hp-terminal">
            <div class="hp-terminal-bar">
              <span class="l0-label">Incident queue</span>
            </div>
            <div class="inv-queue-list">
              <Show when={!sample()} fallback={
                <a class="inv-q-item" href="/investigate/incident" style={{ 'text-decoration': 'none', color: 'inherit', display: 'block' }}>
                  <div class="inv-q-top"><span class="inv-pri pri--high">HIGH</span><span class="inv-q-time">{sampleWhen(CAMERA.scan)}</span></div>
                  <div class="inv-q-title">Kitchen camera contacted a malware host</div>
                  <div class="inv-q-meta">10.66.0.42 · open · sample</div>
                </a>
              }>
              <Show when={queueStatus() !== 'loading'} fallback={<LiveState kind="loading" label="Loading incidents…" />}>
                <Show when={queueStatus() !== 'error' || queueKnown()} fallback={<LiveState kind="error" label="Incident queue unavailable" reason={queueError() ?? undefined} />}>
                  <Show when={incidents().length > 0} fallback={<LiveState kind="empty" label="No incidents yet" reason="Nothing has correlated into an incident on this device yet." />}>
                    <div class="l0-chips" role="group" aria-label="Priority">
                      <For each={priorities()}>{(p) => (
                        <button class={`l0-chip${priority() === p ? ' is-on' : ''}`} aria-pressed={priority() === p} onClick={() => setPriority(p)}>
                          {p || 'All'} · {countOf(p)}
                        </button>
                      )}</For>
                    </div>
                    <div>
                      <label class="l0-label" for="incident-find">Find in title or address</label>
                      <div class="shield-add-row">
                        <input id="incident-find" class="shield-add-input" type="search" value={find()} autocomplete="off" spellcheck={false}
                          onInput={(e) => setFind(e.currentTarget.value)} />
                      </div>
                    </div>
                    <For each={shown()} fallback={<p class="pcard-note">No incident matches.</p>}>
                      {(i) => (
                        <button
                          class={`inv-q-item${selectedId() === i.id ? ' inv-q-item--active' : ''}`}
                          onClick={() => select(i.id)}
                        >
                          <div class="inv-q-top">
                            <span class={`inv-pri pri--${i.priority.toLowerCase()}`}>{i.priority}</span>
                            <span class="inv-q-time">{formatTime(i.ts)}</span>
                          </div>
                          <div class="inv-q-title">{i.title}</div>
                          <div class="inv-q-meta">{who(i)} · {statusText(i)}</div>
                        </button>
                      )}
                    </For>
                  </Show>
                </Show>
              </Show>
              </Show>
            </div>
          </aside>

          {/* Incident detail — real GET /api/incidents/:id */}
          <Show when={!sample()} fallback={
            <div class="inv-detail"><section class="pcard"><p class="l0-label">Sample data</p>
              <p class="l0-card-sub">No device is answering, so the queue shows one sample incident. Open it to see how an incident reads as a story: what happened, why, the evidence and what to do.</p>
              <div class="l0-card-foot"><a class="hp-btn" href="/investigate/incident">Open the sample incident</a></div></section></div>
          }>
          <Show when={selectedId() !== null || (queueStatus() === 'loading')} fallback={
            <div class="inv-detail">
              <Show when={queueKnown()} fallback={<LiveState kind="error" label="Incidents unavailable" reason={queueError() ?? undefined} />}>
                <LiveState kind="empty" label="Nothing to investigate" reason="Incidents appear here by themselves as soon as the device links detections into one." />
              </Show>
              {everywhere()}
            </div>
          }>
          <Show
            when={detailStatus() !== 'loading'}
            fallback={<div class="inv-detail"><LiveState kind="loading" label="Loading incident story…" /></div>}
          >
            <Show
              when={detailStatus() !== 'error' && detail() !== null}
              fallback={<div class="inv-detail"><LiveState kind="error" label="Incident detail unavailable" reason={detailError() ?? undefined} /></div>}
            >
              {(() => {
                const d = detail()!;
                const nodes = d.attack_path.nodes;
                return (
                  <div class="inv-detail">

                    {/* Headline */}
                    <div class="inv-headline">
                      <div class="inv-headline-top">
                        <span class={`inv-pri pri--${d.priority.toLowerCase()}`}>{d.priority}</span>
                        <h2 class="inv-title">{d.title}</h2>
                        <span class="inv-status">{statusText(d)}</span>
                        <a class="inv-status" href={incidentHref(d.id)} style={{ 'text-decoration': 'none' }}>Open the full story →</a>
                      </div>
                      <div class="inv-id">{whoOpen(d)} · {d.id}
                        {/* ADR 0053: reversible, time-bounded actions (heqk device only; refused elsewhere) */}
                        <Show when={d.id.startsWith('inc:heqk:')}>
                          {' · '}
                          <button class="inv-status" disabled={!needsReview(d)}
                            onClick={async () => { setActMsg(await acknowledge(d)); }}>Acknowledge</button>
                          {' '}
                          <button class="inv-status" disabled={!!standIn(d.device_ip)} title={standIn(d.device_ip) ? NO_HOLD_IPV6 : HOLD_MEANS}
                            onClick={async () => { setActMsg(await promptAndRun('hold_ip', d.device_ip, 3600)); }}>Hold source 1 h</button>
                          <Show when={standIn(d.device_ip)}>{' '}<span role="note">{NO_HOLD_IPV6}</span></Show>
                        </Show>
                      </div>
                      <Answer text={actMsg()} class="inv-id" style={{ margin: 0 }} />
                      <p class="inv-summary">{d.explanation.why}</p>
                    </div>

                    <div class="inv-grid">

                      {/* Incident story — the REAL evidence-graph subgraph (attack_path), nearest
                          nodes first; no timestamped narrative exists server-side yet, so this is
                          the evidence itself rather than invented prose. */}
                      <Panel ctx="story · evidence graph" title="INCIDENT STORY">
                        <Show when={nodes.length > 0} fallback={<LiveState kind="empty" label="No linked evidence yet" />}>
                          <ul class="inv-story">
                            <For each={nodes}>
                              {(n) => (
                                <li class="inv-step">
                                  <span class="inv-step-time">{n.type}</span>
                                  <span class="inv-step-dot" style={{ background: toneVar(nodeTone(n.type)) }} aria-hidden="true" />
                                  <span class="inv-step-text">{sourceText(n.label || n.id)}</span>
                                </li>
                              )}
                            </For>
                          </ul>
                        </Show>
                      </Panel>

                      {/* Why AEGIS decided this — the real why/confidence/evidence/model envelope */}
                      <Panel ctx="aegis" title="WHY AEGIS DECIDED THIS">
                        <div class="inv-why-top">
                          <div class="inv-why-stat">
                            <div class="inv-why-big hp-text-gradient">{confidencePct(d.explanation.confidence)}%</div>
                            <div class="inv-why-k">Confidence</div>
                          </div>
                          <div class="inv-why-stat">
                            <div class="inv-why-big">{d.explanation.evidence}</div>
                            <div class="inv-why-k">Evidence artifacts</div>
                          </div>
                          <div class="inv-why-model">
                            <div class="inv-why-k">Model</div>
                            <div class="inv-why-modelv">
                              {d.explanation.model ?? 'No AI planner run'}
                            </div>
                          </div>
                        </div>
                        <div class="inv-hyp-label">Alternative hypotheses</div>
                        <p class="inv-summary">
                          AEGIS's deterministic reconciler doesn't track rejected hypotheses yet —
                          only the correlation above. The BYO-LLM planner (a separate, opt-in leg)
                          hasn't run over this incident.
                        </p>
                      </Panel>

                      {/* MITRE ATT&CK — cross-referenced from real related detections' `mitre` field */}
                      <Panel ctx="mitre" title="MITRE ATT&CK">
                        <Show when={relatedMitre().length > 0} fallback={<LiveState kind="empty" label="No MITRE techniques resolved" reason="The related detections either carry no MITRE tag or have aged out of the loaded detections window." />}>
                          <ul class="inv-mitre">
                            <For each={relatedMitre()}>
                              {(m) => (
                                <li class="inv-tactic">
                                  <span class="inv-tactic-id">{m.id}</span>
                                  <span class="inv-tactic-name">{mitreName(m.id)} · {mitreTactic(m.id)}</span>
                                </li>
                              )}
                            </For>
                          </ul>
                        </Show>
                      </Panel>

                      {/* Evidence summary — real graph facts (no threat-intel/CVE/IOC endpoint yet) */}
                      <Panel ctx="evidence" title="EVIDENCE SUMMARY">
                        <ul class="inv-intel">
                          <li class="inv-intel-row"><span class="inv-intel-label">Threat score</span><span class="inv-intel-val">{Math.round(d.threat_score * 100)}%</span></li>
                          <li class="inv-intel-row"><span class="inv-intel-label">Linked nodes</span><span class="inv-intel-val">{d.attack_path.node_count}</span></li>
                          <li class="inv-intel-row"><span class="inv-intel-label">Linked edges</span><span class="inv-intel-val">{d.attack_path.edge_count}</span></li>
                          <li class="inv-intel-row"><span class="inv-intel-label">Related detections</span><span class="inv-intel-val">{d.explanation.related_events.length}</span></li>
                        </ul>
                      </Panel>

                      {/* Attack Timeline — real GET /api/incidents/:id/timeline (ts-ordered narrative) */}
                      <Panel ctx="timeline" title="ATTACK TIMELINE">
                        <Show when={timelineStatus() !== 'loading'} fallback={<LiveState kind="loading" label="Loading timeline…" />}>
                          <Show when={timelineStatus() !== 'error'} fallback={<LiveState kind="error" label="Timeline unavailable" reason={timelineError() ?? undefined} />}>
                            <Show when={timelineEvents().length > 0} fallback={<LiveState kind="empty" label="No timeline events yet" reason="No detection/flow/process/response nodes have linked into this incident's subgraph yet." />}>
                              <ul class="inv-story">
                                <For each={timelineEvents()}>
                                  {(ev) => (
                                    <li class="inv-step">
                                      <span class="inv-step-time">{formatTime(ev.ts)}</span>
                                      <span class="inv-step-dot" style={{ background: toneVar(nodeTone(ev.kind === 'detection' ? 'det' : ev.kind === 'incident' ? 'inc' : ev.kind)) }} aria-hidden="true" />
                                      <span class="inv-step-text"><span class="inv-tl-kind">[{ev.kind}]</span> {ev.label}</span>
                                    </li>
                                  )}
                                </For>
                              </ul>
                            </Show>
                          </Show>
                        </Show>
                      </Panel>

                      {/* Process Tree — real GET /api/incidents/:id/processes (spawned_by walk) */}
                      <Panel ctx="processes" title={`PROCESS TREE${processStatus() === 'live' ? ` (${processCount()})` : ''}`}>
                        <Show when={processStatus() !== 'loading'} fallback={<LiveState kind="loading" label="Loading process tree…" />}>
                          <Show when={processStatus() !== 'error'} fallback={<LiveState kind="error" label="Process tree unavailable" reason={processError() ?? undefined} />}>
                            <Show when={processRoots().length > 0} fallback={cap('host_telemetry').state === 'granted'
                              ? <LiveState kind="empty" label="No host process telemetry linked yet" reason="No process activity from an endpoint agent has been linked to this incident yet." />
                              : <LiveState kind="empty" label="This device does not see processes" reason="Process trees need an endpoint agent on each computer. This device watches the network, so this panel stays empty; the timeline and evidence above are what it saw." />}>
                              <ul class="inv-proc-tree">
                                <For each={processRoots()}>{(r) => <ProcessTreeItem node={r} depth={0} />}</For>
                              </ul>
                            </Show>
                          </Show>
                        </Show>
                      </Panel>
                    </div>

                    {/* Proposed plan — on a heqk device: the deterministic rule table's proposal (Neuro M8, doc 57),
                        approved by the owner, applied as a time-limited ADR 0053 action. Elsewhere: no planner has run. */}
                    <Show when={d.id.startsWith('inc:heqk:')} fallback={
                      <section class="hp-terminal inv-plan">
                        <div class="hp-terminal-bar">
                          <span class="l0-label">Proposed plan</span>
                        </div>
                        <div class="hp-terminal-body inv-plan-body">
                          <LiveState
                            kind="empty"
                            label="No automated plan proposed yet"
                            reason="AEGIS's deterministic reconciler correlated this incident from evidence alone. The BYO-LLM planner — which would propose a remediation plan as a diff to approve — is a separate, opt-in leg and hasn't run (Model: none, above)."
                          />
                        </div>
                      </section>
                    }>
                      <ProposalPanel ip={d.device_ip} incidentId={d.id} />
                    </Show>

                    {/* Executive Report — the evidence-chain terminus: real GET /api/reports/:id
                        for whichever report was generated FOR this incident (if any). */}
                    <section class="hp-terminal inv-plan">
                      <div class="hp-terminal-bar">
                        <span class="l0-label">Executive report</span>
                      </div>
                      <div class="hp-terminal-body inv-plan-body">
                        <Show when={reportDetailStatus() !== 'loading'} fallback={<LiveState kind="loading" label="Loading report…" />}>
                          <Show when={reportDetailStatus() !== 'error'} fallback={<LiveState kind="error" label="Report unavailable" reason={reportDetailError() ?? undefined} />}>
                            <Show
                              when={reportDetail() !== null}
                              fallback={<LiveState kind="empty" label="No executive report generated yet for this incident" reason="Report generation (EvidenceGraph::generate_report) is a separate step from incident correlation and hasn't run for this incident yet." />}
                            >
                              {(() => {
                                const rep = reportDetail()!;
                                return (
                                  <>
                                    <p class="inv-plan-summary">{rep.summary}</p>
                                    <div class="inv-why-top">
                                      <div class="inv-why-stat">
                                        <div class="inv-why-big hp-text-gradient">{confidencePct(rep.report.confidence)}%</div>
                                        <div class="inv-why-k">Confidence</div>
                                      </div>
                                      <div class="inv-why-stat">
                                        <div class="inv-why-big">{rep.report.evidence_node_ids.length}</div>
                                        <div class="inv-why-k">Evidence nodes cited</div>
                                      </div>
                                      <div class="inv-why-stat">
                                        <div class="inv-why-big">{rep.report.response_taken.length}</div>
                                        <div class="inv-why-k">Response actions</div>
                                      </div>
                                      <div class="inv-why-model">
                                        <div class="inv-why-k">Generated</div>
                                        <div class="inv-why-modelv">{formatTime(rep.report.generated_ts)}</div>
                                      </div>
                                    </div>
                                    <Show when={rep.report.mitre_techniques.length > 0}>
                                      <div class="inv-hyp-label">MITRE techniques</div>
                                      <ul class="inv-plan-steps">
                                        <For each={rep.report.mitre_techniques}>
                                          {(t) => <li class="inv-plan-step">{mitreLabel(t)}</li>}
                                        </For>
                                      </ul>
                                    </Show>
                                    <div class="inv-hyp-label">Evidence cited — drill into any node</div>
                                    <ul class="inv-plan-steps">
                                      <For each={rep.report.evidence_node_ids}>
                                        {(nid) => (
                                          <li class="inv-plan-step">
                                            <button class="inv-node-chip" onClick={() => void exploreEvidenceNode(nid)}>{nid}</button>
                                          </li>
                                        )}
                                      </For>
                                    </ul>
                                  </>
                                );
                              })()}
                            </Show>
                          </Show>
                        </Show>
                      </div>
                    </section>

                    {everywhere()}
                  </div>
                );
              })()}
            </Show>
          </Show>
          </Show>
          </Show>
        </div>
      </main>

    </AppShell>
  );
};

export default InvestigateApp;
