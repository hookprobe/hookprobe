/**
 * deviceCert — `/api/health` `tls`: what the device certificate covers and whether the address this browser used
 * is on it. Null until the device reports it (no certificate loaded, or an older device).
 */
import { createSignal } from 'solid-js';

export interface DeviceCert { names: string[]; ips: string[]; requestHostCovered: boolean }

export const [deviceCert, setDeviceCert] = createSignal<DeviceCert | null>(null);

// The device writes "?" for a name it cannot print.
const list = (v: unknown): string[] => (Array.isArray(v) ? v.filter((s): s is string => typeof s === 'string' && s !== '' && s !== '?') : []);

export function parseDeviceCert(v: unknown): DeviceCert | null {
  if (!v || typeof v !== 'object') return null;
  const o = v as Record<string, unknown>;
  if (typeof o.request_host_covered !== 'boolean') return null;
  return { names: list(o.names), ips: list(o.ips), requestHostCovered: o.request_host_covered };
}
