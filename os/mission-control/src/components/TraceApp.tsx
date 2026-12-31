// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * TraceApp — "Follow the packet" (/investigate/trace). Design: docs/design/follow-the-packet.md.
 *
 * Pick a connection or a detection; see each step it took as a picture, a timeline and the evidence behind it.
 * The three views share one selection. Read-only: nothing here changes the device.
 *
 *   ?id=flow:…|det:…   that trace (&at= a detection's time)   ?device=<ip>  ?dst=<ip[:port]>  ?incident=<id>   what to list
 *   ?demo=<key>        a simulated journey, labelled DEMO DATA and never listed with live rows
 *
 * Live rows come from /api/flows, /api/devices, /api/detections, /api/incidents and /api/network, as Observe
 * reads them. The device lists live connections only, so one it stops listing stays here as history until the page closes.
 */
import { type Component, For, Index, Show, createEffect, createMemo, createSignal, on, onCleanup, onMount, untrack } from 'solid-js';
import '../styles/trace.css';
import { deviceStats, substrate } from '../store/mock';
import { healthChecked } from '../store/health';
import { fetchJson } from '../store/api';
import { parseIncident } from '../store/explain';
import { flows, flowsStatus, devices, refetch as refetchObs } from '../store/obsLive';
import { detections, detectStatus, refetchDetections, startDetectLive } from '../store/detectLive';
import { incidents, startInvestigateLive } from '../store/investigateLive';
import { networkView, startNetworkLive } from '../store/networkLive';
import { SAMPLE_NOW } from '../store/sampleClock';
import { incidentHref, traceHref } from '../store/routes';
import {
  END_TEXT, EVIDENCE, EVIDENCE_ORDER, STEP_MS, advance, buildJourney, carry, deviceName, docFromDetection, docFromFlow, docFromRefusal, findDetection, fold, follow, groupsOf, keepFlows, linkedEarlier, linkedName, membersOf, moved, namesSource, parseRefusals, passes, pickRows, refusalId, stamp, start,
  type Evidence, type Journey, type KeptFlow, type Known, type LiveFacts, type PathDoc, type Play, type Refusal,
} from '../store/journey';
import { demos } from '../store/journeyDemo';
import { layout } from '../store/journeyLayout';
import AppShell from './AppShell';
import Icon from './Icon';
import JourneyCanvas, { type Move, type Pick } from './JourneyCanvas';
import JourneyTimeline from './JourneyTimeline';
import JourneyInspector from './JourneyInspector';
import NetworkHistory from './NetworkHistory';

const POLL_MS = 10_000;
const LIST_MAX = 50;
/** The most rows one answer of /api/flows holds. */
const FLOWS_MAX = 256;
const WINDOWS: [number, string][] = [[0, 'Any time'], [300, 'Last 5 minutes'], [3600, 'Last hour'], [86400, 'Last day']];
const STEP_WINDOWS: [number, string][] = [[0, 'Whole journey'], [0.01, 'Last 10 ms'], [1, 'Last second'], [60, 'Last minute']];
const nowS = () => Math.floor(Date.now() / 1000);

const TraceApp: Component = () => {
  const q = new URLSearchParams(location.search);
  const [demoAsked, setDemoAsked] = createSignal(q.has('demo'));
  const [id, setId] = createSignal<string | null>(q.has('demo') ? null : q.get('id'));
  const [demoKey, setDemoKey] = createSignal(q.get('demo') ?? '');
  const [device, setDevice] = createSignal(q.get('device') ?? '');
  const [dst, setDst] = createSignal(q.get('dst') ?? '');
  const [incident, setIncident] = createSignal(q.get('incident') ?? '');
  const [only, setOnly] = createSignal<ReadonlySet<string> | undefined>();
  /** How many detections the incident has; the device names its newest ones only. */
  const [incidentSize, setIncidentSize] = createSignal(0);
  const [incidentFault, setIncidentFault] = createSignal<'' | 'gone' | 'error'>('');
  const [round, setRound] = createSignal(0);
  const [proto, setProto] = createSignal('');
  const [windowS, setWindowS] = createSignal(0);
  const [text, setText] = createSignal('');
  const [picking, setPicking] = createSignal(!q.has('id') && !q.has('demo'));

  /** No device answers (preview): only the demo journeys exist. On a device they open on request. */
  const preview = () => healthChecked() && !substrate();
  const demo = () => demoAsked() || preview();
  const list = createMemo(() => demos(SAMPLE_NOW));

  // ── live rows ────────────────────────────────────────────────────────────────────────────────
  const [kept, setKept] = createSignal<ReadonlyMap<string, KeptFlow>>(new Map());
  /** When the connections and the detections were last answered. */
  const [updated, setUpdated] = createSignal(0);
  const [detectedAt, setDetectedAt] = createSignal(0);
  const [clock, setClock] = createSignal(nowS());
  /** What the device refused to private networks upstream (`/api/lan-access`), as last read. A reading that fails keeps it. */
  const [refused, setRefused] = createSignal<{ list: Refusal[]; at: number }>();
  const [refusedStatus, setRefusedStatus] = createSignal<'loading' | 'live' | 'error'>('loading');
  const readRefused = () => void fetchJson<unknown>('/api/lan-access').then(parseRefusals, () => null).then((list) => {
    if (list) setRefused({ list, at: nowS() });
    setRefusedStatus(list ? 'live' : 'error');
  });
  onMount(() => {
    startDetectLive(); startInvestigateLive(); startNetworkLive();
    const tick = () => { setClock(nowS()); setRound((r) => r + 1); if (!document.hidden && !demo()) { void refetchObs(FLOWS_MAX); void refetchDetections(); readRefused(); } };
    void refetchObs(FLOWS_MAX);
    readRefused();
    const t = setInterval(tick, POLL_MS);
    document.addEventListener('visibilitychange', tick);
    onCleanup(() => { clearInterval(t); document.removeEventListener('visibilitychange', tick); });
  });
  // `flows` changes only when the device answered; the store sets it before its status, so the status is not asked here.
  createEffect(on(flows, (rows) => { setKept((k) => keepFlows(k, rows, nowS())); setUpdated(nowS()); setClock(nowS()); }, { defer: true }));
  createEffect(on(detections, () => setDetectedAt(nowS()), { defer: true }));
  createEffect(() => {
    const i = incident();
    if (!i) { setIncidentFault(''); return; }
    if (demo() || !substrate()) return;
    round();   // asked again with every poll: an incident grows
    if (document.hidden) return;
    const failed = (why: 'gone' | 'error') => { if (incident() === i) setIncidentFault(why); };
    void fetchJson<unknown>(`/api/incidents/${encodeURIComponent(i)}`).then((r) => {
      const d = parseIncident(r);
      if (!d) { failed('error'); return; }
      if (incident() !== i) return;
      setIncidentFault(''); setIncidentSize(d.explanation.evidence);
      if (!untrack(only)) setDevice(d.device_ip);
      setOnly(new Set(d.explanation.related_events));
    }).catch((e: unknown) => failed(/HTTP 404/.test(String(e)) ? 'gone' : 'error'));
  });

  const facts = createMemo<LiveFacts>(() => ({
    devices: devices(), detections: detections(), flows: [...kept().values()].filter((k) => !k.gone).map((k) => k.row), past: [...kept().values()].filter((k) => k.gone), incidents: incidents(),
    gatewayIp: networkView()?.lan?.ip, wanIp: networkView()?.wan?.ip || undefined, lanCidr: networkView()?.lan?.cidr, refused: refused(),
  }));
  /** The list of an incident is empty until the device says what belongs to it: never everybody's traffic instead. */
  const rows = createMemo(() => (incident() && !only() ? [] : pickRows(facts(), kept(), { device: device(), destination: dst(), proto: proto(), windowS: windowS(), text: text(), only: only() }, clock())));
  const rowIds = createMemo(() => rows().slice(0, LIST_MAX).map((r) => r.id));
  const rowById = createMemo(() => new Map(rows().map((r) => [r.id, r])));
  const deviceIps = createMemo(() => [...new Set([device(), ...devices().map((d) => d.ip)])].filter(Boolean));
  let deviceBox: HTMLSelectElement | undefined;
  createEffect(() => { deviceIps(); if (deviceBox) deviceBox.value = device(); });   // options changed: the box still says what is filtered
  const loaded = () => flowsStatus() !== 'loading' && detectStatus() !== 'loading';

  // Opened from a device, an incident or a destination: show the newest match at once, unless the operator picks first.
  let auto = q.has('device') || q.has('dst') || q.has('incident');
  createEffect(() => {
    if (!auto || demo() || id() || !loaded() || !(device() || dst() || incident())) return;
    if (incident() && !only()) return;
    const first = rows()[0];
    if (first) choose(first.id);
  });

  const choose = (next: string) => { auto = false; setId(next); setPicking(false); history.replaceState(null, '', traceHref({ id: next })); };
  const chooseDemo = (key: string) => { setDemoKey(key); setPicking(false); history.replaceState(null, '', traceHref({ demo: key })); };

  // ── the journey ──────────────────────────────────────────────────────────────────────────────
  let last: { id: string; doc: PathDoc; at: number; known?: Known } | null = null;
  const linked = { id: q.get('id'), ts: Number(q.get('at')) };
  /** `stray`: something else was asked for than the demo journey that is shown, because no device answers. */
  const found = createMemo<{ doc: PathDoc | null; gone: boolean; stray?: boolean }>(() => {
    if (demo()) {
      const own = list().find((d) => d.key === demoKey()) ?? list().find((d) => incident() && d.doc.incidentId === incident()) ?? list().find((d) => device() && d.doc.source.startsWith(`${device()}:`));
      return { doc: (own ?? list()[0]).doc, gone: false, stray: !own && !demoAsked() && !!(id() || device() || dst() || incident()) };
    }
    const i = id();
    if (!i) return { doc: null, gone: false };
    const k = kept().get(i);
    const d = findDetection(detections(), i, last?.id === i ? last.known : linked.id === i && linked.ts > 0 ? { ts: linked.ts } : undefined);
    const r = i.startsWith('refused:') ? refused() : undefined, b = r?.list.find((x) => refusalId(x) === i);
    const now = b ? docFromRefusal(b, facts(), r!.at) : k ? docFromFlow(k.row, facts(), k.gone ? k.listedAt : undefined) : d ? docFromDetection(d, facts()) : null;
    if (now) { last = { id: now.id, doc: now, at: b ? r!.at : k?.listedAt ?? nowS(), known: b || k ? undefined : d }; return { doc: now, gone: !!k?.gone }; }
    return { doc: last?.id === i ? { ...last.doc, lastSeenText: `Last listed ${stamp(last.at)}` } : null, gone: true };   // rolled out of the device's list: keep what was shown
  });
  const doc = () => found().doc;
  // The address of the page names what is shown: a detection with its time, and under its new number after a restart.
  createEffect(() => {
    const now = doc(), i = id();
    if (!now || !i || demo()) return;
    if (now.id !== i) { setId(now.id); return; }
    const at = last?.id === i ? last.known?.ts : undefined;
    if (at) history.replaceState(null, '', traceHref({ id: i, at: String(at) }));
  });
  const j = createMemo<Journey | null>(() => { const d = doc(); return d ? buildJourney(d) : null; });

  const narrow = matchMedia('(max-width: 767px)');
  const [dir, setDir] = createSignal<'row' | 'column'>(narrow.matches ? 'column' : 'row');
  const turn = () => setDir(narrow.matches ? 'column' : 'row');
  narrow.addEventListener('change', turn);
  onCleanup(() => narrow.removeEventListener('change', turn));

  /** Whether the steps inside the gateway are one box: the operator's word, or else folded when the whole path does not fit at full size. */
  const [foldAsked, setFoldAsked] = createSignal<boolean | null>(null);
  const [room, setRoom] = createSignal(Infinity);
  const [selected, setSelected] = createSignal<Pick>(null);
  const [way, setWay] = createSignal<'up' | 'down' | null>(null);
  const [classes, setClasses] = createSignal<ReadonlySet<Evidence>>(new Set(EVIDENCE_ORDER));
  const [stepWindow, setStepWindow] = createSignal(0);
  const [play, setPlay] = createSignal<Play>({ at: -1, playing: false, dir: 1, speed: 1 });
  const [move, setMove] = createSignal<Move>(null);
  const steps = () => j()?.steps ?? [];

  // Another trace: the whole path is shown and the place it ended is explained. A live update of the same trace changes neither.
  createEffect(on(j, (now, before) => {
    if (!now) return;
    if (before && now.id === before.id) {
      const sel = selected();
      const c = carry(before.steps, now.steps, play().at, sel?.type === 'step' ? sel.id : null);
      if (c.at !== play().at) setPlay((p) => ({ ...p, at: c.at }));
      if (sel?.type === 'step' && c.chosen !== sel.id) setSelected(c.chosen ? { type: 'step', id: c.chosen } : null);
      if (sel?.type === 'node' && !membersOf(now, sel.id).some((m) => now.nodes.some((n) => n.id === m))) setSelected(now.endNode ? { type: 'node', id: now.endNode } : null);   // another box took its place
      return;
    }
    setMove(null);
    setFoldAsked(null);
    setPlay((p) => ({ ...p, at: now.steps.length - 1, playing: false }));
    setSelected(now.endNode ? { type: 'node', id: now.endNode } : null);
    setWay(null);
  }));

  const tooWide = createMemo(() => dir() === 'row' && !!j() && layout(j()!.nodes, j()!.steps, 'row').width > room());
  const folded = createMemo<ReadonlySet<string>>(() => new Set(j() && (foldAsked() ?? tooWide()) ? groupsOf(j()!) : []));
  const shown = createMemo(() => (j() ? fold(j()!, folded()) : { nodes: [], steps: [] }));
  /** What is selected, as drawn: a box that was folded away is its group's box, and a group that was opened is its first box. */
  const drawn = createMemo<Pick>(() => {
    const s = selected();
    if (s?.type !== 'node' || shown().nodes.some((n) => n.id === s.id)) return s;
    const all = j()?.nodes ?? [], g = all.find((n) => n.id === s.id)?.group;
    const id = g ? `group:${g}` : all.find((n) => `group:${n.group}` === s.id)?.id;
    return id ? { type: 'node', id } : s;
  });
  const reached = createMemo(() => new Set(steps().slice(0, play().at + 1).map((s) => s.id)));
  const lit = createMemo(() => {
    const only_ = way() && drawn()?.type === 'node' ? follow(j()!, membersOf(j()!, drawn()!.id), way()!) : null;
    return new Set(steps().filter((s) => passes(j()!, s, { classes: classes(), windowS: stepWindow() }) && (!only_ || only_.has(s.id))).map((s) => s.id));
  });

  const goTo = (i: number, playing = false) => {
    const at = Math.max(-1, Math.min(steps().length - 1, i));
    const m = moved(steps(), play().at, at);
    setPlay((p) => ({ ...p, at, playing }));
    setWay(null);
    const s = steps()[at];
    setSelected(s ? { type: 'step', id: s.id } : null);
    if (s && !shown().steps.some((x) => x.id === s.id)) setFoldAsked(false);   // the step is inside a folded box: open it
    setMove(m && { ...m, ms: (STEP_MS / play().speed) * 0.8 });
  };
  const pick = (p: Pick) => {
    if (p?.type === 'step') { goTo(steps().findIndex((s) => s.id === p.id)); return; }
    setSelected(p); setWay(null);
    setPlay((x) => ({ ...x, at: steps().length - 1, playing: false }));
  };
  createEffect(() => {
    const p = play();
    if (!p.playing) return;
    const t = setTimeout(() => { const n = advance(p, steps().length); goTo(n.at, n.playing); }, STEP_MS / p.speed);
    onCleanup(() => clearTimeout(t));
  });
  const toggleClass = (c: Evidence) => setClasses((s) => { const n = new Set(s); if (n.has(c)) n.delete(c); else n.add(c); return n; });

  /** The state of the list this trace comes from. */
  const source = () => (id()?.startsWith('det:') ? detectStatus() : isRefusal() ? refusedStatus() : flowsStatus());
  const isDetection = () => !!id()?.startsWith('det:');
  const isRefusal = () => !!id()?.startsWith('refused:');
  /** When the lists this trace needs and cannot read were last read; empty = all answer. */
  const failing = () => [...(flowsStatus() === 'error' ? [updated()] : []), ...(isDetection() && detectStatus() === 'error' ? [detectedAt()] : []), ...(isRefusal() && refusedStatus() === 'error' ? [refused()?.at ?? 0] : [])];
  const freshness = () => {
    if (demo()) return 'DEMO DATA · simulated data';
    if (failing().length) { const since = Math.min(...failing()); return since ? `Not updated since ${stamp(since)}. Trying again.` : 'The device is not answering. Trying again.'; }
    if (found().gone) return 'History: the device no longer lists this';
    return `Live · updated ${stamp(isDetection() ? detectedAt() : isRefusal() ? refused()!.at : updated())}`;
  };
  /** Detections about the network or the device itself: there is no traffic to follow, but they are there. */
  const unnamed = createMemo(() => detections().filter((d) => !namesSource(d)).length);
  /** The address without its port, when there is one. */
  const addressOf = (place: string) => /^(\d+(?:\.\d+){3})(?::\d+)?$/.exec(place)?.[1];
  const evidenceLine = (x: Journey) => {
    const rest = (['declared', 'inferred', 'unknown'] as Evidence[]).filter((c) => x.counts[c]).map((c) => `${x.counts[c]} ${EVIDENCE[c].word.toLowerCase()}`);
    return `${x.seen} of ${x.total} steps seen${rest.length ? `, ${rest.join(', ')}` : ''}`;
  };
  const filtered = () => !!(device() || dst() || incident() || proto() || windowS() || text());
  const clearFilters = () => { setDevice(''); setDst(''); setIncident(''); setOnly(undefined); setProto(''); setWindowS(0); setText(''); };
  /** Detections the device keeps and did not send: its answer ends when its buffer is full. (Its count is up to 30 s old.) */
  const cut = () => (detectStatus() === 'live' ? (deviceStats()?.detections ?? 0) - detections().length : 0);
  /** Go back to the list, narrowed to one device or one destination. */
  const showList = (q: { device?: string; dst?: string }) => { clearFilters(); setDevice(q.device ?? ''); setDst(q.dst ?? ''); setPicking(true); document.querySelector('.tr-pick')?.scrollIntoView({ block: 'start' }); };
  const others = () => j()?.steps.filter((s) => s.alt) ?? [];
  const title = (n: string) => j()?.nodes.find((x) => x.id === n)?.title ?? n;

  return (
    <AppShell path="/investigate/trace">
      <main class="pro-main" aria-label="Follow the packet">
        <div class="pro-head">
          <div>
            <p class="pro-crumb"><a href="/investigate/queue">Investigate</a> / Follow the packet</p>
            <h1 class="pro-title">Follow the packet</h1>
            <p class="pro-sub">Pick a connection or a detection. See each step it took, and how each step is known.</p>
          </div>
          <Show when={!preview() && healthChecked()}>
            <div class="l0-head-actions">
              <Show when={demo()} fallback={<button class="hp-btn" onClick={() => { setDemoAsked(true); setPicking(true); }}>Demo journeys</button>}>
                <button class="hp-btn" onClick={() => { setDemoAsked(false); setPicking(true); history.replaceState(null, '', traceHref(id() ? { id: id()! } : {})); }}>Back to live traffic</button>
              </Show>
            </div>
          </Show>
        </div>

        <Show when={demo() && !preview()}>
          <div class="hp-banner hp-banner--sample tr-demo" role="status"><strong>DEMO DATA</strong> Simulated data. Nothing here happened on your network.</div>
        </Show>

        <Show when={found().stray}>
          <p class="plan-diff-warn" role="note">No device is answering, so {id() ? `the trace ${id()}` : incident() ? `the incident ${incident()}` : `the traffic of ${device() || dst()}`} cannot be shown. This is a demo journey.</p>
        </Show>

        <details class="pcard tr-pick" open={picking()} onToggle={(e) => setPicking(e.currentTarget.open)} onInput={() => { auto = false; }}>
          <summary>{demo() ? `Demo journeys (${list().length})` : `What to follow (${rows().length})`}</summary>
          <Show when={!demo()} fallback={
            <ul class="tr-demos">
              <For each={list()}>{(d) => <li><button class="hp-btn" aria-pressed={doc()?.id === d.doc.id} onClick={() => chooseDemo(d.key)}><b>{d.name}</b><span>{d.line}</span></button></li>}</For>
            </ul>
          }>
            <div class="tr-filters">
              <label>Device<select ref={deviceBox} onChange={(e) => { setDevice(e.currentTarget.value); setOnly(undefined); setIncident(''); }}>
                <option value="">Every device</option>
                <For each={deviceIps()}>{(ip) => <option value={ip}>{deviceName(ip, facts())}</option>}</For>
              </select></label>
              <label>Protocol<select value={proto()} onChange={(e) => setProto(e.currentTarget.value)}>
                <option value="">Every protocol</option><For each={['tcp', 'udp', 'icmp']}>{(x) => <option value={x}>{x}</option>}</For>
              </select></label>
              <label>Started<select value={String(windowS())} onChange={(e) => setWindowS(Number(e.currentTarget.value))}><For each={WINDOWS}>{([v, l]) => <option value={String(v)}>{l}</option>}</For></select></label>
              <label>Search<input value={text()} onInput={(e) => setText(e.currentTarget.value)} placeholder="address, name or rule" /></label>
              <Show when={filtered()}><button class="hp-btn" onClick={clearFilters}>Clear</button></Show>
            </div>
            <Show when={dst()}><p class="pcard-note">Only traffic to {dst()}. A service can have several addresses, so another device may have used it at a different one.</p></Show>
            <Show when={only()}><p class="pcard-note">Only the detections of incident {incident()}.{incidentSize() > only()!.size ? ` The device names the newest ${only()!.size} of ${incidentSize()}.` : ''}
              <Show when={incidentSize() > only()!.size}>{' '}<button class="tr-open" onClick={() => { setIncident(''); setOnly(undefined); }}>Show everything of this device</button></Show></p></Show>
            <Show when={proto()}><p class="pcard-note">Detections do not report a protocol, so they are left out.</p></Show>
            <Show when={rows().length > 0} fallback={
              <p class="l0-muted" role="status">{incidentFault() === 'gone' && !only() ? 'The device no longer has this incident.'
                : incidentFault() && !only() ? 'Cannot read this incident right now. Trying again every 10 s.'
                : !loaded() || (incident() && !only()) ? 'Loading traffic from this device…'
                : flowsStatus() === 'error' && detectStatus() === 'error' ? 'Cannot read traffic from this device right now. Trying again every 10 s. Nothing shown here is demo data.'
                : filtered() ? 'Nothing matches these filters.' : `No connection is listed and ${unnamed() ? 'no detection names an address' : 'nothing was detected'}. Traffic shows up here as soon as a device goes online.`}</p>
            }>
              <div class="l0-table-wrap tr-rows">
                <table class="l0-table obs-table">
                  <thead><tr><th scope="col">Time</th><th scope="col">What</th><th scope="col">From</th><th scope="col">Protocol</th><th scope="col">To and result</th></tr></thead>
                  <tbody>
                    {/* Keyed by id, so a poll changes text and never takes a focused button away. */}
                    <For each={rowIds()}>{(key) => (
                      <Show when={rowById().get(key)}>{(r) => (
                        <tr classList={{ 'is-focus': key === id() }}>
                          <td class="tr-time">{stamp(r().ts)}</td>
                          <td>{r().kind}{r().gone ? ' (no longer listed)' : ''}</td>
                          <td>{r().from}</td>
                          <td>{r().proto || '—'}</td>
                          <td><button class="tr-open" onClick={() => choose(key)}>{r().to} · {r().result}</button></td>
                        </tr>
                      )}</Show>
                    )}</For>
                  </tbody>
                </table>
              </div>
              <Show when={rows().length > LIST_MAX}><p class="pcard-note">Showing the newest {LIST_MAX} of {rows().length}. Use the filters to narrow the list.</p></Show>
              <Show when={flows().length >= FLOWS_MAX}><p class="pcard-note">The device lists at most {FLOWS_MAX} connections, so more can be open than are shown.</p></Show>
            </Show>
            <Show when={cut() > 0}><p class="pcard-note">The device keeps {deviceStats()!.detections} detections and sent the newest {detections().length}, so older ones are not listed here.</p></Show>
            <Show when={unnamed() > 0}><p class="pcard-note">{unnamed() === 1 ? '1 detection is' : `${unnamed()} detections are`} about the network or the device itself, so there is no traffic to follow. <a href="/detect/feed">See {unnamed() === 1 ? 'it' : 'them'} in Detect</a>.</p></Show>
          </Show>
        </details>

        <Show when={!demo() && id() && !j() && source() !== 'loading'}>
          <div class="pcard" role="status">
            <Show when={source() === 'live'} fallback={<p>Cannot read this traffic from the device right now. Trying again every 10 s.</p>}>
              <Show when={isDetection() && cut() > 0} fallback={<p>This traffic is no longer in the device's list.</p>}>
                <p>This detection is not among the newest {detections().length} that the device sent. It keeps {deviceStats()!.detections}, so it may still have it.</p>
              </Show>
              <p class="pcard-note">The device lists live connections and its newest detections only. Pick something else above.</p>
            </Show>
          </div>
        </Show>

        <Show when={j()}>{(x) => (
          <>
            <section class="pcard" aria-label="Trace">
              <div class="tr-head">
                <h2 class="tr-title">{x().title}</h2>
                {/* Read out only when it is a problem, not every ten seconds. */}
                <span class="inc-status" role={!demo() && (failing().length || found().gone) ? 'status' : undefined}>{freshness()}</span>
              </div>
              <div class="tr-facts">
                <p>Ended<b>{END_TEXT[x().end].word}</b></p>
                <p>Evidence<b>{evidenceLine(x())}</b></p>
                <p>From<b>{x().source}</b></p>
                <p>To<b>{x().destination}</b></p>
                <p class="tr-fine">{[`Protocol ${x().proto}`, `First seen ${x().firstSeen === null ? 'not reported' : stamp(x().firstSeen!)}`,
                  x().lastSeenText ?? `Last seen ${x().lastSeen === null ? 'not reported' : stamp(x().lastSeen!)}`, `Trace ${x().id}`].join(' · ')}</p>
              </div>
              <div class="l0-chips tr-classes" role="group" aria-label="How steps are known: show or fade">
                <For each={EVIDENCE_ORDER.filter((c) => x().steps.some((s) => s.evidence === c))}>{(c) => (
                  <button class="l0-chip" classList={{ 'is-on': classes().has(c) }} aria-pressed={classes().has(c)} title={EVIDENCE[c].line} onClick={() => toggleClass(c)}>
                    <svg class={`tr-key jw--${c}`} width="24" height="8" aria-hidden="true"><path class="jw-line" d="M0 4H24" /><Show when={c === 'verified'}><path class="jw-core" d="M0 4H24" /></Show></svg>
                    <Icon name={EVIDENCE[c].icon} inline /> {EVIDENCE[c].word}
                  </button>
                )}</For>
                <label class="tr-window">Time window<select value={String(stepWindow())} onChange={(e) => setStepWindow(Number(e.currentTarget.value))}><For each={STEP_WINDOWS}>{([v, l]) => <option value={String(v)}>{l}</option>}</For></select></label>
              </div>
              <JourneyCanvas nodes={shown().nodes} steps={shown().steps} dir={dir()} selected={drawn()} reached={reached()} lit={lit()}
                onPick={pick} move={move()} folded={folded()} onFold={(g) => setFoldAsked(!folded().has(g))} onRoom={setRoom} />
              <p class="pcard-note">{END_TEXT[x().end].line}{x().note ? ` ${x().note}` : ''}</p>
            </section>

            <div class="tr-split">
              <JourneyTimeline j={x()} play={play()} lit={lit()} onAt={goTo}
                onPlay={(d) => setPlay((p) => start(p, steps().length, d))} onPause={() => setPlay((p) => ({ ...p, playing: false }))} onSpeed={(speed) => setPlay((p) => ({ ...p, speed }))} />
              <div class="tr-side">
                <JourneyInspector j={x()} nodes={shown().nodes} steps={shown().steps} selected={drawn()} way={way()} onWay={setWay} nameOf={(ip) => linkedName(ip, facts())} unsure={(ip) => linkedEarlier(ip, facts())} onDevice={(ip) => showList({ device: ip })} live={!demo()} quiet={play().playing}
                  onSameDestination={!demo() && addressOf(x().destination) ? () => showList({ dst: addressOf(x().destination) }) : undefined} />
                {/* What the graph server holds about this detection's device and address; only where the device has the route (ADR 0089 A4). */}
                <Show when={!demo()}><NetworkHistory related={[x().id]} /></Show>
                <section class="pcard" aria-label="Related">
                  <p class="l0-label">Related</p>
                  <Index each={x().related} fallback={<p class="pcard-note">{!demo() && isDetection() ? 'No other detection and no connection matches this one.' : 'No detection matches this traffic.'}</p>}>{(r) => (
                    <div class="tr-rel">
                      <Show when={!demo()} fallback={<b>{r().label}</b>}><button class="tr-open" onClick={() => choose(r().id)}>{r().label}</button></Show>
                      <span class="pcard-note">{stamp(r().ts)} · {EVIDENCE[r().evidence].word}: {r().why}</span>
                    </div>
                  )}</Index>
                  {/* The sample incident of a demo exists only where no device answers. */}
                  <Show when={x().incidentId && (!demo() || preview())}><a class="hp-btn" href={incidentHref(x().incidentId!)}>Open incident</a></Show>
                  <p class="l0-label">Other paths</p>
                  <For each={others()} fallback={<p class="pcard-note">{demo() ? 'None in this journey.' : 'This device does not report other routes.'}</p>}>{(s) => (
                    <span class="prow"><span>{title(s.from)} {s.verb} {title(s.to)}</span><span>{EVIDENCE[s.evidence].word}</span></span>
                  )}</For>
                </section>
              </div>
            </div>
          </>
        )}</Show>
      </main>
    </AppShell>
  );
};

export default TraceApp;
