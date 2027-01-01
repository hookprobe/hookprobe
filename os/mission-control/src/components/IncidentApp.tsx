/**
 * IncidentApp — one incident as a story (`/investigate/:id`; served from
 * `/investigate/incident/?id=…` until the device maps the canonical path). Wireframe "Investigate";
 * requirements doc §5 "Incident story (the key screen)".
 *
 *   left (8)  tabs: Story · Evidence · Graph · Executive summary
 *   right (4) Why this was decided (confidence, evidence, model, ATT&CK) · Proposed plan
 *
 * Live data: /api/incidents/:id, …/timeline, …/processes, /api/evidence/graph, /api/reports/:id.
 * The device correlates deterministically: when no AI planner ran, the model line says so and no
 * plan is invented; the Copilot can propose one (PlanDiff, staged → applying → verified).
 * Below 1024 px the plan column moves under the story; a slim sticky "Review plan" bar (not the
 * whole plan card, which covered the story on phones) jumps to it. Story steps and graph nodes open
 * the Evidence tab at their item.
 */
import { type Component, For, Show, createEffect, createMemo, createSignal, onMount } from 'solid-js';
import { substrate, setCopilotOpen, setCopilotQuery } from '../store/mock';
import { healthChecked } from '../store/health';
import { promptAndRun } from '../store/actions';
import { formatTime, mitreName, mitreLabel, mitreTactic, type IncidentTimelineEvent, type ProcessTreeNode } from '../store/api';
import {
  detail, detailStatus, detailError, fetchIncidentDetail, mitreForRelatedEvents,
  timelineEvents, timelineStatus, fetchIncidentTimeline,
  processRoots, fetchIncidentProcessTree,
  reportDetail, reportDetailStatus, syncReportForIncident,
  acknowledge, type RelatedMitre,
} from '../store/investigateLive';
import { needsReview, statusText } from '../store/review';
import { incidentIdFromLocation, incidentHref, traceHref } from '../store/routes';
import { sourceText } from '../store/sourceName';
import { RELATION } from '../store/graphWalk';
import { CAMERA } from '../store/sampleClock';
import { remember } from '../store/recents';
import AppShell from './AppShell';
import PlanDiff from './PlanDiff';
import DigDeeper from './DigDeeper';
import { CaseCard, IncidentDeep, SAMPLE_INCIDENT, SAMPLE_DETECTIONS } from './IncidentExplain';
import { DeviceExplanation } from './DeviceExplanation';
import { detections, startDetectLive } from '../store/detectLive';
import { INCIDENT_NEW_LEASE, incidentSource } from '../store/deviceNames';
import { devices, readDevices } from '../store/obsLive';
import { confidencePct, parseIncident } from '../store/explain';
import OwnerLabel from './OwnerLabel';
import NetworkHistory from './NetworkHistory';
import { SignInsLink } from './SignIns';

type Tab = 'story' | 'evidence' | 'graph' | 'summary';
const TABS: [Tab, string][] = [['story', 'Story'], ['evidence', 'Evidence'], ['graph', 'Graph'], ['summary', 'Executive summary']];

const KIND: Record<string, string> = { detection: 'Detection', flow: 'Connection', response: 'Response', process: 'Process', file: 'File', registry: 'Registry', incident: 'Incident' };
const NODE: Record<string, string> = { inc: 'Incident', det: 'Detection', dev: 'Device', ioc: 'Indicator', flow: 'Connection', proc: 'Process', act: 'Action' };

/** Shown only when no device answers (preview build), under the Sample-data banner. */
const SAMPLE = {
  id: 'INC-0142', title: 'Kitchen camera contacted a malware host', device_ip: '10.66.0.42', priority: 'HIGH', status: 'open', ts: 0,
  why: "The camera's TLS client matched a known-malicious fingerprint (JA4) on your threat-intel pack, then it tried to connect to 6 other devices. A confirmed scan lets the device isolate it on its own; the isolation ends by itself.",
  confidence: 94, evidence: 4,
  steps: [
    { t: formatTime(CAMERA.dns), engine: 'Senzorium', title: 'Unusual connection', body: 'Kitchen camera opened a TLS connection to a host it has never used before.', kind: 'flow' },
    { t: formatTime(CAMERA.flagged), engine: 'HYDRA', title: 'Client flagged', body: 'Its TLS fingerprint (JA4) is on your threat-intel pack as a known-malicious client (rule 1200125).', kind: 'detection' },
    { t: formatTime(CAMERA.scan), engine: 'NAPSE', title: 'Local scanning detected', body: 'The camera tried to connect to 6 other devices on the network (rule 1200113).', kind: 'detection' },
    { t: formatTime(CAMERA.isolated), engine: 'AEGIS', title: 'Isolated automatically', body: 'Internet and LAN access cut for 1 hour (it ends by itself). DHCP and DNS keep working.', kind: 'response' },
  ],
  plan: [
    { kind: 'changed' as const, text: 'camera: isolated for 1 h → isolated until you release it' },
    { kind: 'added' as const, text: 'Shield: always block the name it connected to' },
    { kind: 'added' as const, text: 'notify me if it repeats' },
  ],
};

const ProcItem: Component<{ n: ProcessTreeNode; depth: number }> = (p) => (
  <li style={{ 'padding-left': `${p.depth * 16}px` }}>
    <span class="prow"><span>pid {p.n.pid} · {p.n.name} <span class="l0-muted">{p.n.cmdline}</span></span><span>{formatTime(p.n.ts)}</span></span>
    <Show when={p.n.children.length}><ul style={{ 'list-style': 'none', margin: 0, padding: 0 }}><For each={p.n.children}>{(c) => <ProcItem n={c} depth={p.depth + 1} />}</For></ul></Show>
  </li>
);

const IncidentApp: Component = () => {
  const [id, setId] = createSignal<string | null>(null);
  const [tab, setTab] = createSignal<Tab>('story');
  const [msg, setMsg] = createSignal('');
  const [mitre, setMitre] = createSignal<RelatedMitre[]>([]);
  const [resolved, setResolved] = createSignal(false);
  /** Evidence row to highlight after a story step or graph node is clicked (sample: row index; live: node id). */
  const [focus, setFocus] = createSignal<string | null>(null);
  const showEvidence = (key: string | null) => {
    setFocus(key); setTab('evidence');
    requestAnimationFrame(() => document.querySelector('[aria-label="Incident story"] tr.is-focus')?.scrollIntoView({ block: 'nearest' }));
  };
  const rowClass = (key: string) => (focus() === key ? 'is-focus' : '');

  onMount(() => {
    startDetectLive(); // the related detections: trigger source and attack path
    void readDevices(); // the name beside the address
    setId(incidentIdFromLocation(location));
    setResolved(true);
  });
  createEffect(() => {
    const i = id();
    if (!i || !substrate()) return;
    void fetchIncidentDetail(i);
    void fetchIncidentTimeline(i);
    void fetchIncidentProcessTree(i);
    void syncReportForIncident(i);
  });
  createEffect(() => {
    const d = detail();
    if (d && d.id === id()) {
      void mitreForRelatedEvents(d.explanation.related_events).then((m) => { if (detail() === d) setMitre(m); });
      remember({ key: `incident:${d.id}`, type: 'Incident', title: d.title, href: incidentHref(d.id), scope: sourceText(d.device_ip) });
    }
  });

  const sample = () => healthChecked() && !substrate();
  createEffect(() => {
    if (sample()) remember({ key: `incident:${SAMPLE.id}`, type: 'Incident', title: SAMPLE.title, href: incidentHref(SAMPLE.id), scope: SAMPLE.device_ip });
  });
  const d = () => (detail() && detail()!.id === id() ? detail() : null);
  const item = (nid: string) => sourceText(d()?.attack_path.nodes.find((n) => n.id === nid)?.label || nid);
  /** The record with its optional extensions (explain.ts), or the labelled sample in preview. */
  const xd = () => (sample() ? SAMPLE_INCIDENT : parseIncident(d()));
  const xdets = () => (sample() ? SAMPLE_DETECTIONS : detections());
  /** heqk gives an incident the time of its newest detection (`render_incident`, mcstate.rs), so that time moves: it is not when the incident was opened. */
  const timeWord = () => (d()?.id.startsWith('inc:heqk:') ? 'newest detection at' : 'opened');
  /** Whose incident it is: the device's name with the address, only when its lease covers every detection of the incident. */
  const source = createMemo(() => {
    const i = d();
    return i ? incidentSource(devices(), i.device_ip, detections().filter((x) => x.src_ip === i.device_ip).map((x) => x.ts), i.explanation.evidence) : null;
  });

  const title = () => (sample() ? SAMPLE.title : d()?.title ?? (id() ?? 'Incident'));
  const priority = () => (sample() ? SAMPLE.priority : d()?.priority ?? '');
  const status = () => (sample() ? SAMPLE.status : d() ? statusText(d()!) : '');
  /** heqk reports a 0–1 fraction (0.5 / 0.9); planners may report 0–100. Show a percentage either way. */
  const confidence = () => (sample() ? SAMPLE.confidence : confidencePct(d()?.explanation.confidence ?? 0));
  const askCopilot = () => { setCopilotQuery(`Explain incident ${id() ?? ''} and propose a plan`); setCopilotOpen(true); };

  const storyRows = (): { meta: string; title: string; body: string; kind: string }[] => {
    if (sample()) return SAMPLE.steps.map((s) => ({ meta: `${s.t} · ${s.engine}`, title: s.title, body: s.body, kind: s.kind }));
    return timelineEvents().map((e: IncidentTimelineEvent) => ({ meta: `${formatTime(e.ts)} · ${KIND[e.kind] ?? e.kind}`, title: e.label, body: '', kind: e.kind }));
  };

  return (
    <AppShell path="/investigate/incident">
      <main class="pro-main" aria-label="Incident story">
        <Show when={!resolved() || id() || sample()} fallback={
          <div class="l0-card"><p>No incident selected.</p><a class="hp-btn" href="/investigate/queue">Open the incident queue</a></div>
        }>
          <Show when={sample() && id() && id() !== SAMPLE.id}>
            <p class="plan-diff-warn" role="note" style={{ margin: 0 }}>{id()} is not in the sample data (no device is answering), so the sample incident {SAMPLE.id} is shown instead.</p>
          </Show>
          <div class="pro-head">
            <div style={{ 'min-width': 0 }}>
              <p class="pro-crumb"><a href="/investigate/queue">Investigate</a> / <a href="/investigate/queue">Queue</a> / {sample() ? SAMPLE.id : id()}</p>
              <div class="inc-head-row">
                <h1 class="pro-title">{title()}</h1>
                <Show when={priority()}><span class={`sev sev--${priority().toLowerCase()}`}>{priority()}</span></Show>
                <Show when={status()}><span class="inc-status">{status()}</span></Show>
              </div>
              <p class="pro-sub">
                {sample() ? `Sample data · ${SAMPLE.device_ip} · ATT&CK T1071 Application Layer Protocol · opened ${formatTime(CAMERA.isolated)}`
                  : d() ? `${source()!.text} · ${d()!.explanation.related_events.length} related detection${d()!.explanation.related_events.length === 1 ? '' : 's'} · ${timeWord()} ${formatTime(d()!.ts)}` : ''}
              </p>
              <Show when={!sample() && source()?.newLease}><p class="pro-sub" data-new-lease>{INCIDENT_NEW_LEASE}</p></Show>
            </div>
            <div class="l0-head-actions">
              <Show when={!sample() && d()?.id.startsWith('inc:heqk:')}>
                <button class="hp-btn" disabled={!needsReview(d()!)} onClick={async () => setMsg(await acknowledge(d()!))}>Acknowledge</button>
                <button class="hp-btn" title="Hold internet traffic from and to this address for 1 hour (ends by itself). Traffic between two devices in your network goes on." onClick={async () => setMsg(await promptAndRun('hold_ip', d()!.device_ip, 3600))}>Hold source 1 h</button>
              </Show>
              <button class="hp-btn" onClick={askCopilot}>Ask Copilot</button>
            </div>
          </div>
          <Show when={msg()}><p class="pro-sub" role="status">{msg()}</p></Show>

          <Show when={sample() || detailStatus() !== 'error'} fallback={
            <div class="l0-card"><p>This incident could not be loaded.</p><p class="pcard-note">{detailError()}</p><a class="hp-btn" href="/investigate/queue">Back to the queue</a></div>
          }>
            <div class="inc-layout">
              <section style={{ display: 'flex', 'flex-direction': 'column', gap: '16px', 'min-width': 0 }}>
                <div class="tabs" role="tablist" aria-label="Incident views">
                  <For each={TABS}>{([t, label]) => (
                    <button class="tab" role="tab" id={`tab-${t}`} aria-selected={tab() === t} aria-controls={`panel-${t}`} onClick={() => setTab(t)}>{label}</button>
                  )}</For>
                </div>

                <div role="tabpanel" id={`panel-${tab()}`} aria-labelledby={`tab-${tab()}`} class="pcard">
                  <Show when={tab() === 'story'}>
                    <Show when={storyRows().length > 0} fallback={<p class="pcard-note">{!sample() && timelineStatus() === 'loading' ? 'Loading the story…' : 'No timeline events recorded for this incident.'}</p>}>
                      <ol class="story">
                        <For each={storyRows()}>{(s, i) => (
                          <li class="story-step">
                            <span class="story-rail" aria-hidden="true">
                              <span class={`story-dot story-dot--${s.kind}`} />
                              <Show when={i() < storyRows().length - 1}><span class="story-line" /></Show>
                            </span>
                            <button class="story-body story-link" aria-label={`${s.title}: show the evidence`} onClick={() => showEvidence(sample() ? `s${i()}` : null)}>
                              <span class="story-meta">{s.meta}</span>
                              <span class="story-title">{s.title}</span>
                              <Show when={s.body}><span class="l0-card-sub">{s.body}</span></Show>
                            </button>
                          </li>
                        )}</For>
                      </ol>
                    </Show>
                  </Show>

                  <Show when={tab() === 'evidence'}>
                    <Show when={!sample()} fallback={
                      <div class="l0-table-wrap"><table class="l0-table"><thead><tr><th>Time</th><th>Type</th><th>Entity</th><th>Kept</th></tr></thead><tbody>
                        <tr class={rowClass('s0')}><td>{formatTime(CAMERA.dns)}</td><td>DNS query</td><td>Kitchen camera</td><td>Raw · 7 days</td></tr>
                        <tr class={rowClass('s1')}><td>{formatTime(CAMERA.flagged)}</td><td>Intel match</td><td>Domain</td><td>Kept</td></tr>
                        <tr class={rowClass('s2')}><td>{formatTime(CAMERA.scan)}</td><td>Flows ×6</td><td>LAN devices</td><td>Raw · 7 days</td></tr>
                        <tr class={rowClass('s3')}><td>{formatTime(CAMERA.isolated)}</td><td>Action</td><td>Isolation</td><td>Audit log</td></tr>
                      </tbody></table></div>
                    }>
                      <p class="l0-label">Linked evidence · {d()?.attack_path.node_count ?? 0} items</p>
                      <div class="l0-table-wrap"><table class="l0-table"><thead><tr><th>Type</th><th>Item</th></tr></thead><tbody>
                        <For each={d()?.attack_path.nodes ?? []}>{(nd) => <tr class={rowClass(nd.id)}><td>{NODE[nd.type] ?? nd.type}</td><td style={{ 'overflow-wrap': 'anywhere' }}>{item(nd.id)}</td></tr>}</For>
                      </tbody></table></div>
                      <Show when={processRoots().length > 0}>
                        <p class="l0-label">Process tree</p>
                        <ul style={{ 'list-style': 'none', margin: 0, padding: 0 }}><For each={processRoots()}>{(r) => <ProcItem n={r} depth={0} />}</For></ul>
                      </Show>
                      <a class="l0-link-row" href="/detect/feed">See the detections in Detect →</a>
                    </Show>
                  </Show>

                  <Show when={tab() === 'graph'}>
                    <div class="chain" role="list" aria-label={sample() ? 'Attack path' : 'Linked items'}>
                      <Show when={!sample()} fallback={
                        <For each={[['Kitchen camera', 's0'], ['DNS lookup', 's0'], ['Malware host', 's1'], ['Isolated', 's3']]}>{([x, k], i) => (
                          <><span role="listitem"><button class="chain-node chain-link" onClick={() => showEvidence(k)}>{x}</button></span><Show when={i() < 3}><span aria-hidden="true">→</span></Show></>
                        )}</For>
                      }>
                        {/* No arrows: the device links these items to the incident, it does not say in which order traffic met them. */}
                        <For each={d()?.attack_path.nodes ?? []}>{(nd) => (
                          <span role="listitem"><button class="chain-node chain-link" onClick={() => showEvidence(nd.id)}><em>{NODE[nd.type] ?? nd.type}</em>{item(nd.id)}</button></span>
                        )}</For>
                      </Show>
                    </div>
                    {/* The items above say what is linked; these say how. */}
                    <Show when={!sample()}>
                      <For each={d()?.attack_path.edges ?? []}>{(e) => <p class="l0-card-sub" data-link style={{ margin: 0, 'overflow-wrap': 'anywhere' }}><b>{item(e.src)}</b> {RELATION[e.type] ?? e.type} <b>{item(e.dst)}</b></p>}</For>
                    </Show>
                    <p class="pcard-note">{sample() ? 'Select a step to see its evidence.' : `Select an item to see it in the evidence. ${d()?.attack_path.node_count ?? 0} items linked by ${d()?.attack_path.edge_count ?? 0} relations in the evidence graph, in no order.`}</p>
                    <Show when={sample() || id()}><div><a class="hp-btn" href={traceHref({ incident: sample() ? SAMPLE.id : id()! })}>Follow the packet</a></div></Show>
                  </Show>

                  <Show when={tab() === 'summary'}>
                    <h2 style={{ margin: 0, 'font-size': '16px' }}>Executive summary</h2>
                    <Show when={!sample()} fallback={
                      <p>A camera in the kitchen tried to reach a known malware server and probe other devices. HookProbe isolated it within seconds. No data left the network. Recommended next step: update or replace the camera.</p>
                    }>
                      <Show when={reportDetail() && reportDetail()!.incident_id === id()} fallback={
                        <p class="l0-muted">{reportDetailStatus() === 'loading' ? 'Loading the report…' : `No report generated yet. What the device knows: ${d()?.explanation.why ?? ''}`}</p>
                      }>
                        <p>{reportDetail()!.summary}</p>
                        <Show when={reportDetail()!.report.response_taken.length > 0}>
                          <p class="l0-label">Response taken</p>
                          <For each={reportDetail()!.report.response_taken}>{(r) => <span class="prow"><span>{r.action} · {r.target}</span><span>{r.status}</span></span>}</For>
                        </Show>
                        <p class="pcard-note">Report generated {formatTime(reportDetail()!.report.generated_ts)} · a point-in-time snapshot of the evidence.</p>
                      </Show>
                    </Show>
                    <div><button class="hp-btn" onClick={() => window.print()}>Print or save as PDF</button></div>
                  </Show>
                </div>
                <div class="inc-plan-bar">
                  <span>{sample() ? `Proposed plan · ${SAMPLE.plan.length} changes` : 'No plan proposed yet'}</span>
                  <button class="hp-btn hp-btn--primary" onClick={() => document.getElementById('inc-plan')?.scrollIntoView({ block: 'start', behavior: 'smooth' })}>Review plan</button>
                </div>
              </section>

              <aside class="inc-side" aria-label="Decision">
                <Show when={xd()}><CaseCard d={xd()!} dets={xdets()} timeline={sample() ? [] : timelineEvents()} sample={sample()} asset={sample() ? undefined : source()?.text} /></Show>
                {/* Mounted anew when preview turns into a device (or back), so its state never mixes the two. */}
                <Show when={xd()}>
                  <Show when={sample()} fallback={<DeviceExplanation incidentId={xd()!.id} sample={false} />}>
                    <DeviceExplanation incidentId={null} sample />
                  </Show>
                </Show>
                <div class="pcard">
                  <p class="l0-label">Why this was decided</p>
                  <p style={{ margin: 0 }}>{sample() ? SAMPLE.why : d()?.explanation.why ?? '…'}</p>
                  <div class="l0-meter" role="img" aria-label={`Confidence ${confidence()}%`}>
                    <span class="l0-meter-track"><span class="l0-meter-fill" style={{ width: `${confidence()}%` }} /></span>
                    <span class="l0-num">{confidence()}%</span>
                  </div>
                  <span class="prow"><span>Evidence items</span><span>{sample() ? SAMPLE.evidence : d()?.explanation.evidence ?? '—'}</span></span>
                  <span class="prow"><span>Decided by</span><span>{sample() ? 'local · deterministic' : d()?.explanation.model ?? 'device rules · no AI model'}</span></span>
                  <Show when={mitre().length > 0}>
                    <p class="l0-label">ATT&amp;CK</p>
                    <For each={mitre()}>{(m) => <span class="prow"><span>{mitreLabel(m.id)}</span><span>{mitreTactic(m.id)}</span></span>}</For>
                  </Show>
                  <details>
                    <summary class="pcard-note" style={{ cursor: 'pointer' }}>Alternative hypotheses</summary>
                    <p class="pcard-note">{sample() ? 'Firmware update server misconfigured (4%).' : 'None recorded: the device correlates by rule, not by competing hypotheses. Ask Copilot to weigh alternatives.'}</p>
                  </details>
                </div>

                <Show when={!sample() && d()}><NetworkHistory related={d()!.explanation.related_events ?? []} /></Show>
                <Show when={!sample() && d()}><SignInsLink address={(d() as unknown as { device_ip?: string }).device_ip} /></Show>
                <Show when={!sample() && d()}><OwnerLabel target={d()!.id} label={(d() as unknown as { label?: unknown }).label} /></Show>

                <div class="pcard" id="inc-plan">
                  <Show when={sample()} fallback={
                    <>
                      <p class="l0-label">Proposed plan</p>
                      <p class="l0-card-sub">No plan has been proposed for this incident. The device's own response is in the story. Ask Copilot to propose a plan you can approve.</p>
                      <div><button class="hp-btn hp-btn--primary" onClick={askCopilot}>Ask Copilot for a plan</button></div>
                    </>
                  }>
                    <PlanDiff lines={SAMPLE.plan} disabledReason="Sample data: no device is connected to apply this plan." onApprove={() => Promise.reject(new Error('Preview: no device is connected to apply this.'))} />
                  </Show>
                </div>
              </aside>
            </div>
          </Show>
        </Show>
        <Show when={xd()}>
          <DigDeeper title="Incident" crumb="incident → attack path → rule → sealed evidence → raw record">
            <IncidentDeep d={xd()!} dets={xdets()} timeline={sample() ? [] : timelineEvents()} sample={sample()} />
          </DigDeeper>
        </Show>
      </main>
    </AppShell>
  );
};

export default IncidentApp;
