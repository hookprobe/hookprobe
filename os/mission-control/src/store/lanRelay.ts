/**
 * lanRelay — `/api/health` `lan_relay` (os/kernel/kernel/src/lanrelay.rs, written by http.rs), fed by
 * store/health.ts. Counters since the device started; a field that is undefined was not reported.
 */
import { createSignal } from 'solid-js';

export interface LanRelay {
  relayed?: number;
  refusedPolicy?: number;
  refusedNotLeased?: number;
}

/** undefined = no answer yet; null = the device did not report `lan_relay`. */
export const [lanRelay, setLanRelay] = createSignal<LanRelay | null | undefined>(undefined);

const num = (v: unknown) => (typeof v === 'number' ? v : undefined);

export function parseLanRelay(v: unknown): LanRelay | null {
  if (!v || typeof v !== 'object') return null;
  const o = v as Record<string, unknown>;
  return { relayed: num(o.relayed), refusedPolicy: num(o.refused_policy), refusedNotLeased: num(o.refused_not_leased) };
}
