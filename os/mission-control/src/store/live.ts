/**
 * live — Mission Control's real-data layer for the standalone Layer-0 landing (`/`).
 *
 * Wires the EXISTING mock signals (`store/mock.ts`) to the device's real read API (served by
 * heqk: `os/kernel/kernel/src/http.rs`) —
 * this is the "one real UI workspace off mocks end-to-end" proof: Organism Status orb +
 * Security pillar / "needs you" queue on the calm landing page.
 *
 * Fetch-and-subscribe, never a hard dependency: if the API is unreachable (a dev box with no
 * device behind it, or a device that hasn't first-booted yet), every
 * signal this module would update simply keeps its `store/mock.ts` default — the existing
 * Layer-0 mock experience is the graceful fallback, never a broken screen (same "capability-
 * gated, never a broken button" posture MissionControl.md asks of the whole UI).
 *
 * What's wired here:
 *  - Organism Status orb: `GET /api/qsecbit` → the resilience% + heartbeat sparkline.
 *    QSECBIT's `score` is a RISK score in `[0,1]`, LOWER = healthier (see
 *    heqk `mcstate.rs` `qs_row`: risk milli-units written as `0.xxx`), so resilience% is
 *    `(1.0 − score) * 100.0` — `resiliencePct` below applies exactly that.
 *  - "Needs you" and the bell: the incident list of `store/investigateLive.ts`, started here for every page.
 *  - Live updates: `GET /api/stream` (SSE) → score deltas as they land, so the orb
 *    updates without a page reload ("Living, not refreshing").
 *
 * What's NOT wired (stays on mock — no ingest path into the evidence graph yet for these):
 *  Shield (ads/malware blocked counts), My Network (device/zone counts), Get Online (WAN/Wi-Fi
 *  status), and Timeline & Export's retention/storage figures. The Mission Control (`/mission`) MSSP dashboard and
 *  the Investigate incident-story/hypotheses narrative also stay fully mocked.
 */

import { setQsecbit, setQsecbitKnown, setHeartbeat, heartbeatLive, setHeartbeatLive, setLastCheckedAt } from './mock';
import {
  fetchJson, openStream, parseStreamPayload,
  type QsecbitScoreRow, type QsecbitResponse,
} from './api';
import { startIncidentQueue } from './investigateLive';

/** qsecbit's `score` is risk in `[0,1]`, lower = healthier; Mission Control shows resilience%. */
function resiliencePct(score: number): number {
  return Math.max(0, Math.min(100, Math.round((1 - score) * 100)));
}

/** `EvidenceGraph::list_qsecbit` orders newest-first; the sparkline wants chronological order. */
function applyQsecbitHistory(history: QsecbitScoreRow[]): void {
  if (history.length === 0) {
    return;
  }
  const chrono = [...history].reverse().map((r) => resiliencePct(r.score));
  // A 1-point sparkline renders as a dot, not a line — pad so `heartbeat`'s consumers (which all
  // assume >=2 points, e.g. Home's heartbeat polyline) never receive a degenerate array.
  setHeartbeat(chrono.length >= 2 ? chrono.slice(-20) : [...chrono, ...chrono]);
  setHeartbeatLive(true);
  setQsecbit(resiliencePct(history[0].score)); setQsecbitKnown(true);
}

const RETRY_MS = 5_000;
let first: Promise<boolean> | null = null;

/**
 * Call from `onMount` (client-only: fetch/EventSource don't exist during Astro's build-time pre-render). A second call
 * gets the first answer. Returns `true` when the device reported its score, `false` when it did not answer (the caller's
 * sample animation may then run in a preview build). A device that was only slow is asked again until it answers.
 */
export function startLiveUpdates(): Promise<boolean> {
  return (first ??= begin());
}

async function readScore(): Promise<boolean> {
  try {
    const r = await fetchJson<QsecbitResponse>('/api/qsecbit?limit=20');
    applyQsecbitHistory(r.history ?? []);
    setLastCheckedAt(Date.now());
    return true;
  } catch (e) {
    console.debug('[hookprobe] no score from a device:', e);
    // 404: nothing serves the API here (a preview build).
    if (!(e instanceof Error && / HTTP 404$/.test(e.message))) setTimeout(() => void readScore(), RETRY_MS);
    return false;
  }
}

async function begin(): Promise<boolean> {
  startIncidentQueue();
  try {
    openStream().addEventListener('update', (ev) => {
      const payload = parseStreamPayload((ev as MessageEvent<string>).data);
      if (!payload) {
        console.debug('[hookprobe] malformed SSE payload, ignoring this tick');
        return;
      }
      if (payload.qsecbit && payload.qsecbit.length > 0) {
        const latest = payload.qsecbit[payload.qsecbit.length - 1];
        const pct = resiliencePct(latest.score);
        setQsecbit(pct); setQsecbitKnown(true);
        // never append a real value to the sample series: start the device's own series instead
        setHeartbeat((prev) => (heartbeatLive() ? [...prev, pct].slice(-20) : [pct, pct]));
        setHeartbeatLive(true);
        setLastCheckedAt(Date.now());
      }
    });
  } catch (e) {
    console.debug('[hookprobe] SSE stream failed to open, staying on the last fetched values:', e);
  }
  return readScore();
}
