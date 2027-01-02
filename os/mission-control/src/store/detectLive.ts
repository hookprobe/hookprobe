/**
 * detectLive — Detect (§4, NAPSE) real-data layer: `GET /api/detections` + `/api/stream` deltas.
 *
 * Mirrors `store/live.ts`'s fetch-and-subscribe pattern, but — unlike the Layer-0 orb, which keeps
 * `store/mock.ts`'s defaults as a silent fallback — this module is honest about its OWN loading/
 * live/error/empty status via `detectStatus()`, because `DetectApp` must render a real "loading" or
 * "API unreachable" state rather than quietly showing the old static demo feed as if it were live
 * (see the build brief: "do NOT fall back to mock data silently").
 *
 * `ENGINES` (docs/architecture/MissionControl.md §4's per-engine hit counts) is now PARTLY real (ADR 0026):
 * `GET /api/engines` reports REAL loaded-rule counts / last-run data for Sigma + YARA (their own
 * status files), honestly labelled `source: "mock"` for Suricata/AI Detection/Behavioral (no
 * backing engine exists yet) — see `engines()`/`enginesStatus()` below. `COVERAGE` (the ATT&CK
 * rule-coverage bars) still has no backing total-rule-catalog denominator, so `DetectApp` keeps
 * rendering `detectMock.ts`'s static values for THAT one panel only, clearly labelled "mock".
 * `TOP_TECHNIQUES` below IS derived from real detections (technique ids the API actually
 * returned, named via `api.ts`'s public MITRE taxonomy table) once live data has loaded.
 */

import { createSignal } from 'solid-js';
import {
  fetchJson, openStream, parseStreamPayload, severityLabel, formatTime, mitreName, mitreTactic,
  type DetectionRow, type DetectionsResponse,
} from './api';
import { atMostEvery, namesNew } from './timing';

export type LiveStatus = 'loading' | 'live' | 'error';

export const [detections, setDetections] = createSignal<DetectionRow[]>([]);
export const [detectStatus, setDetectStatus] = createSignal<LiveStatus>('loading');
export const [detectError, setDetectError] = createSignal<string | null>(null);

/** One `GET /api/engines` row — see heqk `mcstate.rs` `render_engines` for the exact shape.
 * `source` is the honesty flag: heqk always sends `"real"` (its own detection tiers); `"mock"` would
 * mark a row with no backing engine. */
export interface EngineRow {
  name: string;
  kind: string | null;
  source: 'real' | 'mock';
  status: 'active' | 'not_yet_run' | 'unknown';
  loaded_rules: number | null;
  skipped_rules: number | null;
  hits: number | null;
  last_run_ts: number | null;
}

interface EnginesResponse {
  engines: EngineRow[];
}

export const [engines, setEngines] = createSignal<EngineRow[]>([]);
export const [enginesStatus, setEnginesStatus] = createSignal<LiveStatus>('loading');

/** All the device keeps (DET_CAP in mcstate.rs). It answers fewer, without saying so, when they do not fit its buffer. */
/** Whether the device has sent its detections. Before that, "none" is not known. */
export const detectKnown = (): boolean => detectStatus() === 'live' || detections().length > 0;

const LIMIT = 256;

/** Read the list again (the trace page does this on a timer: a stream that dropped may have missed a row). */
export async function refetchDetections(): Promise<void> {
  try {
    const res = await fetchJson<DetectionsResponse>(`/api/detections?limit=${LIMIT}`);
    setDetections(res.detections ?? []);
    setDetectStatus('live');
    setDetectError(null);
  } catch (e) {
    setDetectStatus('error');
    setDetectError(e instanceof Error ? e.message : String(e));
  }
}

async function refetchEngines(): Promise<void> {
  try {
    const res = await fetchJson<EnginesResponse>('/api/engines');
    setEngines(res.engines ?? []);
    setEnginesStatus('live');
  } catch (e) {
    setEnginesStatus('error');
    console.debug('[hookprobe] /api/engines fetch failed:', e);
  }
}

/** The list is read at most this often, however fast the stream speaks. */
const READ_MS = 1_000;
/** The engines hold one count that no detection moves (Shield DNS). When the stream names nothing new they are read
 *  at most this often: as often as the incident list (`investigateLive.ts`). */
const ENGINES_MS = 5_000;

let started = false;

/** Call once from `DetectApp`'s `onMount`. Idempotent — a second call is a no-op. */
export function startDetectLive(): void {
  if (started) return;
  started = true;

  void refetchDetections();
  void refetchEngines();

  try {
    const es = openStream();
    // heqk's `update` comes with every score sample and always carries its newest five detections, new or not
    // (`sample_qsecbit` and `render_update`, mcstate.rs). Read as "something is new" it made every open page read
    // the whole list and the engines again with each sample, and under attack with each detection.
    const read = atMostEvery(READ_MS, () => {
      void refetchDetections();
      void refetchEngines(); // a new detection likely bumped an engine's own hit count too
    });
    const enginesOnly = atMostEvery(ENGINES_MS, () => void refetchEngines());
    es.addEventListener('update', (ev) => {
      const message = ev as MessageEvent<string>;
      const named = parseStreamPayload(message.data)?.detections;
      if (!named?.length) return;
      // The streamed row is narrower than `DetectionRow`, so the list is read again and the row is not trusted.
      // A list that could not be read is read again in any case: the stream is how it recovers.
      if (detectStatus() !== 'live' || namesNew(detections(), named)) read();
      else enginesOnly();
    });
    es.onerror = () => {
      /* EventSource auto-reconnects; nothing to do here except not throw on every retry */
    };
  } catch (e) {
    console.debug('[hookprobe] Detect SSE stream failed to open:', e);
  }
}

// ── real-data derivations (KPIs + top techniques) ───────────────────────────
//
// Computed purely from whatever `detections()` currently holds — never a fabricated number. A
// severity/technique count over the currently-loaded page (bounded by `LIMIT`) is honestly labelled
// "loaded", not "24h", because the read-API has no time-windowed aggregate endpoint yet.

export interface DetectKpi {
  label: string;
  value: string;
  tone: 'red' | 'amber' | 'blue' | 'purple' | 'grey';
}

export function computeKpis(rows: DetectionRow[]): DetectKpi[] {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const techniques = new Set<string>();
  for (const r of rows) {
    bySeverity[severityLabel(r.severity)] += 1;
    if (r.mitre) techniques.add(r.mitre);
  }
  return [
    { label: 'Detections (loaded)', value: String(rows.length), tone: 'blue' },
    { label: 'Critical',            value: String(bySeverity.critical), tone: 'red' },
    { label: 'High',                value: String(bySeverity.high),     tone: 'amber' },
    { label: 'Medium + Low',        value: String(bySeverity.medium + bySeverity.low), tone: 'grey' },
    { label: 'Techniques observed', value: String(techniques.size), tone: 'purple' },
  ];
}

export interface DetectTechnique {
  id: string;
  name: string;
  tactic: string;
  count: number;
}

export function computeTopTechniques(rows: DetectionRow[], top = 5): DetectTechnique[] {
  const counts = new Map<string, number>();
  for (const r of rows) {
    if (!r.mitre) continue;
    counts.set(r.mitre, (counts.get(r.mitre) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, top)
    .map(([id, count]) => ({ id, name: mitreName(id), tactic: mitreTactic(id), count }));
}

export { severityLabel, formatTime };
