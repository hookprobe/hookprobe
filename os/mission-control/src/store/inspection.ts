// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * inspection — the refusal counters of `/api/health` `inspection` (os/kernel/kernel/src/inspstats.rs, written by
 * http.rs), fed by store/health.ts. A field that is undefined was not reported.
 */
import { createSignal } from 'solid-js';

export interface Inspection {
  idsDropOut?: number;
  idsDropIn?: number;
  bindDrop?: number;
  chaddrSpoof?: number;
  gwClaims?: number;
  /** `frag_drop` + `out_frag_drop`, only when both are reported. */
  fragments?: number;
}

/** undefined = no answer yet; null = the device did not report `inspection`. */
export const [inspection, setInspection] = createSignal<Inspection | null | undefined>(undefined);

const num = (v: unknown) => (typeof v === 'number' ? v : undefined);

export function parseInspection(v: unknown): Inspection | null {
  if (!v || typeof v !== 'object') return null;
  const o = v as Record<string, unknown>;
  const fragIn = num(o.frag_drop);
  const fragOut = num(o.out_frag_drop);
  return {
    idsDropOut: num(o.ids_drop_out),
    idsDropIn: num(o.ids_drop_in),
    bindDrop: num(o.bind_drop),
    chaddrSpoof: num(o.chaddr_spoof),
    gwClaims: num(o.gw_claims),
    fragments: fragIn === undefined || fragOut === undefined ? undefined : fragIn + fragOut,
  };
}
