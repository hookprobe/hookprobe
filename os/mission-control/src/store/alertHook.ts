/**
 * alertHook — heqk `/api/alert-hook`: where the device sends alerts (ntfy, Gotify or JSON webhook).
 * GET is the status; POST op=set|remove is a durable owner write (reason + permanent + owner key).
 */
import { createSignal } from 'solid-js';
import { fetchJson } from './api';
import { post, refusal, said } from './actions';
import { approve } from './approve';

export interface AlertHookView {
  configured: boolean;
  target?: string; format?: string; path?: string; min_severity?: number;
  sent: number; failed: number; held_back: number; queued: number; last_status: number; max_per_hour: number;
}
export interface AlertHookSettings { ip: string; port: number; format: 'ntfy' | 'gotify' | 'json'; path: string; secret: string; min_severity: 'critical' | 'high' | 'medium' | 'low' }

export const [alertHook, setAlertHook] = createSignal<AlertHookView | null>(null);
export const SEVERITY = ['', 'critical', 'high', 'medium', 'low'];

/** The form filled with the destination in force. The device never shows the secret, so that is typed again. */
export function hookForm(v: AlertHookView | null): AlertHookSettings {
  const [, ip = '', port = ''] = v?.target?.match(/^(.*):(\d+)$/) ?? [];
  const format = (['ntfy', 'gotify', 'json'] as const).find((f) => f === v?.format);
  if (!v?.configured) return { ip: '', port: 80, format: 'ntfy', path: '/hookprobe', secret: '', min_severity: 'high' };
  return { ip, port: Number(port) || 80, format: format ?? 'ntfy', path: v.path ?? '', secret: '', min_severity: (SEVERITY[v.min_severity ?? 2] || 'high') as AlertHookSettings['min_severity'] };
}
export const validIpv4 = (ip: string): boolean => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && ip.split('.').every((n) => Number(n) <= 255);

export async function refreshAlertHook(): Promise<void> {
  try { setAlertHook(await fetchJson<AlertHookView>('/api/alert-hook')); } catch { /* not a heqk device */ }
}

/** Durable write: asks for a reason and the owner key. Returns a message for the UI. */
export async function saveAlertHook(s: AlertHookSettings | null): Promise<string> {
  const a = await approve({ title: s ? 'Send alerts to this destination?' : 'Stop sending alerts?', body: s ? `${s.format} · ${s.ip}:${s.port}${s.path}` : undefined, confirm: s ? 'Save' : 'Remove', destructive: !s, reason: {}, key: {} });
  if (!a) return 'Cancelled.';
  const reason = a.reason, key = a.key;
  const f: Record<string, string> = s
    ? { op: 'set', ip: s.ip, port: String(s.port), format: s.format, path: s.path, secret: s.secret, min_severity: s.min_severity, reason: reason.trim(), permanent: 'true', owner_key: key }
    : { op: 'remove', reason: reason.trim(), permanent: 'true', owner_key: key };
  const r = await said(post('/api/alert-hook', f));
  await refreshAlertHook();
  if (!r.ok) return refusal(r);
  const v = alertHook();
  if (s && v?.configured) return `Saved and read back: alerts go to ${v.target} (${v.format}).`;
  if (!s && v && !v.configured) return 'Removed. The device no longer sends alerts.';
  return 'The device accepted the change but did not report it back yet.';
}
