/**
 * deviceCert — `/api/health` `tls`: what the device certificate covers and whether the address this browser used
 * is on it. Null until the device reports it (no certificate loaded, or an older device).
 */
import { createSignal } from 'solid-js';

export interface DeviceCert { names: string[]; ips: string[]; requestHostCovered: boolean; notAfter: number | null }

export const [deviceCert, setDeviceCert] = createSignal<DeviceCert | null>(null);

// The device writes "?" for a name it cannot print.
const list = (v: unknown): string[] => (Array.isArray(v) ? v.filter((s): s is string => typeof s === 'string' && s !== '' && s !== '?') : []);

/** ASN.1 `YYMMDDhhmmssZ` or `YYYYMMDDhhmmssZ` (UTC) as epoch ms; null for any other text or an impossible date. */
function parseAsn1Time(v: unknown): number | null {
  const m = typeof v === 'string' ? /^(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(v) : null;
  if (!m) return null;
  let [year, month, day, hour, min, sec] = m.slice(1).map(Number);
  if (m[1].length === 2) year += year >= 50 ? 1900 : 2000;
  const d = new Date(0);
  d.setUTCFullYear(year, month - 1, day);
  d.setUTCHours(hour, min, sec, 0);
  // Date rolls 31 February over into March: accept only a date that reads back unchanged.
  const same = d.getUTCMonth() === month - 1 && d.getUTCDate() === day && d.getUTCHours() === hour && d.getUTCMinutes() === min && d.getUTCSeconds() === sec;
  return same ? d.getTime() : null;
}

export function parseDeviceCert(v: unknown): DeviceCert | null {
  if (!v || typeof v !== 'object') return null;
  const o = v as Record<string, unknown>;
  if (typeof o.request_host_covered !== 'boolean') return null;
  return { names: list(o.names), ips: list(o.ips), requestHostCovered: o.request_host_covered, notAfter: parseAsn1Time(o.not_after) };
}
