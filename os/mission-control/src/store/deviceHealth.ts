/**
 * deviceHealth — `/api/health` `last_crash`, `restart_backoff` and `memory` (os/kernel/kernel/src/http.rs),
 * fed by store/health.ts. A field that is undefined was not reported by the device.
 */
import { createSignal } from 'solid-js';

export interface LastCrash { kind?: string; message?: string; esr?: string; elr?: string; far?: string }
export interface DeviceHealth {
  /** null = the start before this one did not end in a crash. */
  lastCrash?: LastCrash | null;
  crashesInARow?: number;
  waitedS?: number;
  heapUsed?: number;
  heapCap?: number;
  framesUsed?: number;
  framesCap?: number;
  pressurePct?: number;
  underPressure?: boolean;
}

export const [deviceHealth, setDeviceHealth] = createSignal<DeviceHealth | null>(null);

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v && typeof v === 'object' ? (v as Obj) : {});
const num = (v: unknown) => (typeof v === 'number' ? v : undefined);
const str = (v: unknown) => (typeof v === 'string' ? v : undefined);

export function parseDeviceHealth(h: unknown): DeviceHealth {
  const top = obj(h);
  const c = top.last_crash;
  const crash = obj(c);
  const b = obj(top.restart_backoff);
  const m = obj(top.memory);
  return {
    lastCrash: c === null ? null : c && typeof c === 'object'
      ? { kind: str(crash.kind), message: str(crash.message), esr: str(crash.esr), elr: str(crash.elr), far: str(crash.far) }
      : undefined,
    crashesInARow: num(b.crashes_in_a_row),
    waitedS: num(b.waited_s),
    heapUsed: num(m.heap_used),
    heapCap: num(m.heap_cap),
    framesUsed: num(m.frames_used),
    framesCap: num(m.frames_cap),
    pressurePct: num(m.pressure_pct),
    underPressure: typeof m.under_pressure === 'boolean' ? m.under_pressure : undefined,
  };
}
