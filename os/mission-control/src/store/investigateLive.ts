/**
 * investigateLive — Investigate (§5, AEGIS) real-data layer: the incident queue
 * (`GET /api/incidents`), the incident-story drill-down (`GET /api/incidents/:id`, the
 * why/confidence/evidence/model/related_events envelope), the incident timeline
 * (`GET /api/incidents/:id/timeline`), the host process tree
 * (`GET /api/incidents/:id/processes`), the executive-report terminus
 * (`GET /api/reports`, `GET /api/reports/:id`), the "everything clickable" evidence-graph
 * explorer (`GET /api/evidence/graph?node=`, `GET /api/evidence/stats`), and `/api/stream` deltas.
 *
 * HONESTY NOTE (read before extending): the real envelopes are still materially narrower than
 * `investigateMock.ts`'s `Incident` shape. The read-API does NOT (yet) carry:
 *   - alternative hypotheses with confidence splits — AEGIS's deterministic reconciler doesn't
 *     track rejected hypotheses today; `InvestigateApp` renders nothing here rather than invent one.
 *   - a per-incident MITRE ATT&CK tactic list from a dedicated endpoint — derived below by
 *     cross-referencing `explanation.related_events` (real `det:`-prefixed node ids) against a
 *     `/api/detections` fetch, so it's real, best-effort (only covers the currently-loaded
 *     detections window).
 *   - a threat-intel panel (CVE/IOC/YARA/Sigma counts) — no such endpoint exists yet.
 *   - a proposed remediation plan (the "plan as a diff") — the BYO-LLM planner leg is not wired;
 *     `model: null` already says this honestly, `InvestigateApp` extends the same honesty to the
 *     plan panel instead of keeping the mock's fabricated plan text.
 * `attack_path` (the incident-detail subgraph) IS now duplicated by the generic
 * `/api/evidence/graph?node=` explorer below — both are kept: `attack_path` is the incident's own
 * subgraph fetched alongside `incident_detail` (no extra round trip), the explorer is the
 * "click any node id, from anywhere" drill-down the evidence graph is supposed to support.
 * These gaps are flagged to the backend agents in the wiring report, not silently guessed at here.
 */

import { createSignal } from 'solid-js';
import {
  fetchJson, openStream,
  type IncidentRow, type IncidentsResponse, type IncidentDetail, type DetectionRow, type DetectionsResponse,
  type IncidentTimelineResponse, type IncidentTimelineEvent,
  type ProcessTreeResponse, type ProcessTreeNode,
  type ReportRow, type ReportsResponse, type ReportDetail,
  type EvidenceGraphResponse, type EvidenceStatsResponse,
} from './api';
import { askAndRun } from './actions';
import { needsReview, noteAcks, rememberAck } from './review';
import { atMostEvery, newestOnly } from './timing';

export type LiveStatus = 'loading' | 'live' | 'error';

// ── incident queue ───────────────────────────────────────────────────────────

export const [incidents, setIncidents] = createSignal<IncidentRow[]>([]);
export const [queueStatus, setQueueStatus] = createSignal<LiveStatus>('loading');
export const [queueError, setQueueError] = createSignal<string | null>(null);

/** The device has answered at least once. Until then nobody may say that there are no incidents. */
export const [queueKnown, setQueueKnown] = createSignal(false);
/** The incidents that still ask for a person (store/review.ts). */
export const toReview = (): IncidentRow[] => incidents().filter(needsReview);

export async function refetchQueue(): Promise<void> {
  try {
    const res = await fetchJson<IncidentsResponse>('/api/incidents?limit=100');
    const rows = res.incidents ?? [];
    noteAcks(rows);
    setIncidents(rows);
    setQueueKnown(true);
    setQueueStatus('live');
    setQueueError(null);
  } catch (e) {
    setQueueStatus('error');
    setQueueError(e instanceof Error ? e.message : String(e));
  }
}

const RETRY_MS = 5_000;
let queueStarted = false;

/** The incident list, read again whenever the device reports a change. Called on every page; a second call does nothing. */
export function startIncidentQueue(): void {
  if (queueStarted) return;
  queueStarted = true;

  const first = async (): Promise<void> => {
    await refetchQueue();
    // 404: nothing serves the API here (a preview build). Any other failure is a device that did not answer yet.
    if (!queueKnown() && !/ HTTP 404$/.test(queueError() ?? '')) setTimeout(() => void first(), RETRY_MS);
  };
  void first();

  try {
    const es = openStream();
    // heqk's update never carries incidents: every update means "something changed, read again" (mcstate.rs).
    const again = atMostEvery(RETRY_MS, () => void refetchQueue());
    es.addEventListener('update', again);
  } catch (e) {
    console.debug('[hookprobe] incident stream failed to open:', e);
  }
}

let started = false;

/** Call once from `InvestigateApp`'s `onMount`. Idempotent. */
export function startInvestigateLive(): void {
  startIncidentQueue();
  if (started) return;
  started = true;

  void refetchReports();
  void fetchEvidenceStats();
}

/** Ask, acknowledge, and read back what the device now says about it. Returns a message for the page. */
export async function acknowledge(i: IncidentRow): Promise<string> {
  const now = incidents().find((x) => x.id === i.id && x.ts > i.ts) ?? i;
  const r = await askAndRun('ack', i.device_ip, 0);
  if (r.ok) {
    rememberAck(now);
    await Promise.all([refetchQueue(), detailStatus() === 'live' && detail()?.id === i.id ? fetchIncidentDetail(i.id, true) : undefined]);
  }
  return r.text;
}

// ── incident detail (selected incident's story/evidence/why-AEGIS) ─────────

export const [detail, setDetail] = createSignal<IncidentDetail | null>(null);
export const [detailStatus, setDetailStatus] = createSignal<LiveStatus>('loading');
export const [detailError, setDetailError] = createSignal<string | null>(null);

const newestDetail = newestOnly();

/** `quiet` reads the same incident again without taking the page away meanwhile. */
export async function fetchIncidentDetail(id: string, quiet = false): Promise<void> {
  const mine = newestDetail();
  if (!quiet) setDetailStatus('loading');
  try {
    const d = await fetchJson<IncidentDetail>(`/api/incidents/${encodeURIComponent(id)}`);
    if (!mine()) return;
    setDetail(d);
    setDetailStatus('live');
    setDetailError(null);
  } catch (e) {
    if (!mine() || quiet) return;
    setDetail(null);
    setDetailStatus('error');
    setDetailError(e instanceof Error ? e.message : String(e));
  }
}

// ── best-effort MITRE cross-reference for the selected incident ─────────────
//
// `related_events` gives real `det:`-prefixed node ids but not their `mitre` field; cross-reference
// against one `/api/detections` fetch. Best-effort: an incident whose detections have aged out of
// this window simply shows no MITRE row rather than a guessed one.

const [detectionsById, setDetectionsById] = createSignal<Map<string, DetectionRow>>(new Map());
/** What the device was asked for and did not have (aged out): asking once more would not find it. */
let gone = '';

async function ensureDetectionsLoaded(ids: string[]): Promise<void> {
  const missing = () => ids.filter((id) => !detectionsById().has(id)).join();
  if (!missing() || missing() === gone) return;
  try {
    const res = await fetchJson<DetectionsResponse>('/api/detections?limit=500');
    setDetectionsById(new Map((res.detections ?? []).map((d) => [d.id, d])));
    gone = missing();
  } catch (e) {
    // Not fatal: the row stays empty now, and the next incident asks again.
    console.debug('[hookprobe] MITRE cross-reference fetch failed:', e);
  }
}

export interface RelatedMitre {
  id: string;
  detectionId: string;
}

/** Loads the detections when one of them is not known yet, and returns the MITRE ids for `relatedEventIds`. */
export async function mitreForRelatedEvents(relatedEventIds: string[]): Promise<RelatedMitre[]> {
  await ensureDetectionsLoaded(relatedEventIds);
  const byId = detectionsById();
  const out: RelatedMitre[] = [];
  const seen = new Set<string>();
  for (const evId of relatedEventIds) {
    const d = byId.get(evId);
    if (d?.mitre && !seen.has(d.mitre)) {
      seen.add(d.mitre);
      out.push({ id: d.mitre, detectionId: evId });
    }
  }
  return out;
}

// ── incident timeline (the real ts-ordered narrative) ────────────────────────

export const [timelineEvents, setTimelineEvents] = createSignal<IncidentTimelineEvent[]>([]);
export const [timelineStatus, setTimelineStatus] = createSignal<LiveStatus>('loading');
export const [timelineError, setTimelineError] = createSignal<string | null>(null);

const newestTimeline = newestOnly();

/** `GET /api/incidents/:id/timeline` — call whenever the selected incident changes. */
export async function fetchIncidentTimeline(id: string): Promise<void> {
  const mine = newestTimeline();
  setTimelineStatus('loading');
  try {
    const r = await fetchJson<IncidentTimelineResponse>(`/api/incidents/${encodeURIComponent(id)}/timeline`);
    if (!mine()) return;
    setTimelineEvents(r.events ?? []);
    setTimelineStatus('live');
    setTimelineError(null);
  } catch (e) {
    if (!mine()) return;
    setTimelineEvents([]);
    setTimelineStatus('error');
    setTimelineError(e instanceof Error ? e.message : String(e));
  }
}

// ── incident process tree (host-layer, walks spawned_by edges) ──────────────

export const [processRoots, setProcessRoots] = createSignal<ProcessTreeNode[]>([]);
export const [processCount, setProcessCount] = createSignal<number>(0);
export const [processStatus, setProcessStatus] = createSignal<LiveStatus>('loading');
export const [processError, setProcessError] = createSignal<string | null>(null);

const newestProcesses = newestOnly();

/** `GET /api/incidents/:id/processes` — call whenever the selected incident changes. */
export async function fetchIncidentProcessTree(id: string): Promise<void> {
  const mine = newestProcesses();
  setProcessStatus('loading');
  try {
    const r = await fetchJson<ProcessTreeResponse>(`/api/incidents/${encodeURIComponent(id)}/processes`);
    if (!mine()) return;
    setProcessRoots(r.roots ?? []);
    setProcessCount(r.process_count ?? 0);
    setProcessStatus('live');
    setProcessError(null);
  } catch (e) {
    if (!mine()) return;
    setProcessRoots([]);
    setProcessCount(0);
    setProcessStatus('error');
    setProcessError(e instanceof Error ? e.message : String(e));
  }
}

// ── reports (the evidence-chain terminus: incident -> report -> back to raw evidence) ───────

export const [reports, setReports] = createSignal<ReportRow[]>([]);
export const [reportsStatus, setReportsStatus] = createSignal<LiveStatus>('loading');
export const [reportsError, setReportsError] = createSignal<string | null>(null);

/** `GET /api/reports` — the full report list (all incidents), newest-generated first. */
export async function refetchReports(): Promise<void> {
  try {
    const r = await fetchJson<ReportsResponse>('/api/reports?limit=200');
    setReports(r.reports ?? []);
    setReportsStatus('live');
    setReportsError(null);
  } catch (e) {
    setReportsStatus('error');
    setReportsError(e instanceof Error ? e.message : String(e));
  }
}

export const [reportDetail, setReportDetail] = createSignal<ReportDetail | null>(null);
export const [reportDetailStatus, setReportDetailStatus] = createSignal<LiveStatus>('loading');
export const [reportDetailError, setReportDetailError] = createSignal<string | null>(null);

const newestReport = newestOnly();

/** `GET /api/reports/:id` — the full drill-back-to-raw-evidence document. */
export async function fetchReportDetail(id: string): Promise<void> {
  const mine = newestReport();
  setReportDetailStatus('loading');
  try {
    const d = await fetchJson<ReportDetail>(`/api/reports/${encodeURIComponent(id)}`);
    if (!mine()) return;
    setReportDetail(d);
    setReportDetailStatus('live');
    setReportDetailError(null);
  } catch (e) {
    if (!mine()) return;
    setReportDetail(null);
    setReportDetailStatus('error');
    setReportDetailError(e instanceof Error ? e.message : String(e));
  }
}

/**
 * Refreshes the report list, then loads the report generated FOR `incidentId` if one exists —
 * call whenever the selected incident changes. No report yet for this incident is an honest
 * `reportDetailStatus === 'live'` + `reportDetail() === null` (an empty state, not an error and
 * not a stuck spinner): report generation is a separate, not-yet-automatic-on-every-incident
 * backend step (see `EvidenceGraph::generate_report`'s doc comment), so "none generated yet" is
 * the common, non-error case.
 */
export async function syncReportForIncident(incidentId: string): Promise<void> {
  const mine = newestReport();
  await refetchReports();
  if (!mine()) return;
  const match = reports().find((r) => r.incident_id === incidentId);
  if (match) {
    await fetchReportDetail(match.id);
  } else {
    setReportDetail(null);
    setReportDetailError(null);
    setReportDetailStatus('live');
  }
}

// ── evidence graph explorer ("everything clickable": drill into ANY node id) ────────────────

export const [graphNodeQuery, setGraphNodeQuery] = createSignal<string>('');
export const [graphResult, setGraphResult] = createSignal<EvidenceGraphResponse | null>(null);
/** 'live' with no result: nobody has asked for a node yet. */
export const [graphStatus, setGraphStatus] = createSignal<LiveStatus>('live');
export const [graphError, setGraphError] = createSignal<string | null>(null);

const newestGraph = newestOnly();

/**
 * `GET /api/evidence/graph?node=<id>` — drills into the subgraph reachable from ANY node id
 * (an incident, a device, a flow, a process, …), not only incidents. Call this from any "clickable"
 * node id in the UI (a `nodes` entry from a previous graph fetch, an `attack_path` node, a
 * process-tree pid's node id, a report's `evidence_node_ids`) to keep drilling.
 */
export async function exploreEvidenceNode(nodeId: string): Promise<void> {
  const id = nodeId.trim();
  if (!id) return;
  const mine = newestGraph();
  setGraphNodeQuery(id);
  setGraphStatus('loading');
  try {
    const g = await fetchJson<EvidenceGraphResponse>(`/api/evidence/graph?node=${encodeURIComponent(id)}`);
    if (!mine()) return;
    setGraphResult(g);
    setGraphStatus('live');
    setGraphError(null);
  } catch (e) {
    if (!mine()) return;
    setGraphResult(null);
    setGraphStatus('error');
    setGraphError(e instanceof Error ? e.message : String(e));
  }
}

// ── evidence stats (retention/size visibility — the graph_stats surface) ────────────────────

export const [evidenceStats, setEvidenceStats] = createSignal<EvidenceStatsResponse | null>(null);
export const [evidenceStatsStatus, setEvidenceStatsStatus] = createSignal<LiveStatus>('loading');
export const [evidenceStatsError, setEvidenceStatsError] = createSignal<string | null>(null);

/** `GET /api/evidence/stats` — per-table node/edge counts + retention/prune state. */
export async function fetchEvidenceStats(): Promise<void> {
  try {
    const s = await fetchJson<EvidenceStatsResponse>('/api/evidence/stats');
    setEvidenceStats(s);
    setEvidenceStatsStatus('live');
    setEvidenceStatsError(null);
  } catch (e) {
    setEvidenceStatsStatus('error');
    setEvidenceStatsError(e instanceof Error ? e.message : String(e));
  }
}
