/**
 * recoveries — what the device repaired by itself and why it last started (GET /api/recoveries,
 * os/kernel/kernel/src/superv.rs). Times are milliseconds of the uptime of the boot that recorded them.
 */
import { createSignal } from 'solid-js';
import { fetchJson } from './api';

export interface Recovery {
  component: string; kind: string; rung: string; outcome: string; repeats: number; t_detect_ms: number;
}
/** One part's processor time per window of `window_ms`; `budget_ms` 0 = measured only, no limit. */
export interface PartLoad {
  component: string; window_ms?: number; budget_ms?: number; peak_us?: number; throttled_windows?: number;
}
export interface RecoveriesView {
  cpu?: PartLoad[];
  total?: number;
  now_ms?: number;
  last_boot?: { reason?: string; culprit?: string | null; detail?: string | null };
  recoveries?: Recovery[];
  /** null after a power cut or on a first boot. */
  previous_boot?: { total?: number; recoveries?: Recovery[] } | null;
}

export const [recoveriesView, setRecoveriesView] = createSignal<RecoveriesView | null>(null);
/** 'absent' = the device gave no answer to /api/recoveries (an older image does not serve it). */
export const [recoveriesState, setRecoveriesState] = createSignal<'unknown' | 'ok' | 'absent'>('unknown');

export async function refreshRecoveries(): Promise<void> {
  try { setRecoveriesView(await fetchJson<RecoveriesView>('/api/recoveries')); setRecoveriesState('ok'); }
  catch { setRecoveriesView(null); setRecoveriesState('absent'); }
}
