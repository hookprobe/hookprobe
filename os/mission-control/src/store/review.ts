// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * review — which incidents still ask for a person.
 *
 * heqk knows two states: `open` and `acknowledged`. An acknowledgement belongs to the source address and stays until the
 * device restarts, also when that source goes on. So this browser remembers what was acknowledged, and an incident asks
 * again when its source does something worse, or is still at it an hour later.
 */
import { createSignal } from 'solid-js';
import type { IncidentRow } from './api';

export const AGAIN_AFTER_S = 3600;
const KEY = 'hp.acks.v1';
const MAX = 256;

type Row = Pick<IncidentRow, 'device_ip' | 'ts' | 'status' | 'threat_score'>;
type Acks = Record<string, { ts: number; score: number }>;

function read(): Acks {
  try { const v = JSON.parse(localStorage.getItem(KEY) ?? '{}'); return v && typeof v === 'object' && !Array.isArray(v) ? v : {}; } catch { return {}; }
}
const [acks, setAcks] = createSignal<Acks>(read());

function keep(next: Acks): void {
  const kept = Object.fromEntries(Object.entries(next).sort((a, b) => b[1].ts - a[1].ts).slice(0, MAX));
  setAcks(kept);
  try { localStorage.setItem(KEY, JSON.stringify(kept)); } catch { /* storage blocked: kept for this page only */ }
}

/** The owner acknowledged what this source did until now. */
export function rememberAck(i: Row): void {
  keep({ ...acks(), [i.device_ip]: { ts: i.ts, score: i.threat_score } });
}

/** Call with every list the device sends: a source acknowledged elsewhere counts from now, a source that is open again starts afresh. */
export function noteAcks(rows: Row[]): void {
  const next = { ...acks() };
  let changed = false;
  for (const i of rows) {
    if (i.status === 'acknowledged' && !next[i.device_ip]) { next[i.device_ip] = { ts: i.ts, score: i.threat_score }; changed = true; }
    if (i.status === 'open' && next[i.device_ip]) { delete next[i.device_ip]; changed = true; }
  }
  if (changed) keep(next);
}

export function needsReview(i: Row): boolean {
  if (i.status === 'resolved' || i.status === 'closed') return false;
  if (i.status !== 'acknowledged') return true;
  const a = acks()[i.device_ip];
  return !!a && (i.threat_score > a.score || i.ts > a.ts + AGAIN_AFTER_S);
}

/** The device's word, and the reason when an acknowledged incident asks again. */
export const statusText = (i: Row): string => (i.status === 'acknowledged' && needsReview(i) ? 'acknowledged, active again' : i.status);
