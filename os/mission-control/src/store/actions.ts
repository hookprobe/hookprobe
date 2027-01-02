/**
 * actions — ADR 0053 operator actions from Mission Control (heqk device).
 * Reversible, time-bounded only; the kernel enforces the limits, writes the audit log and checks the
 * Origin, the per-session CSRF token and a strictly increasing sequence number.
 */
import { createSignal } from 'solid-js';
import { fetchJson, NotRead } from './api';
import { untilAnswered } from './timing';
import { approve } from './approve';
import { healthChecked } from './health';
import { substrate } from './mock';
import { refusedText } from './refused';

export interface ActiveAction { id: number; kind: string; target: string; expires_in_s: number }
export interface AuditRow { session: string; kind: string; target: string; ttl_s: number; ok: boolean; result: string; reason: string }
export interface ActionsView { active: ActiveAction[]; audit: AuditRow[] }

export const [actionsView, setActionsView] = createSignal<ActionsView | null>(null);

/** What is really held, isolated, allowed or paused now. The device also lists acknowledgements, which protect nothing. */
export const protectiveActions = (): ActiveAction[] => (actionsView()?.active ?? []).filter((a) => a.kind !== 'ack');

export async function refreshActions(): Promise<void> {
  try { setActionsView(await fetchJson<ActionsView>('/api/actions')); } catch { /* not a heqk device */ }
}
/** For a page that reads them once: until the device has answered, "none" is not known. */
export const startActions = (): void => untilAnswered(refreshActions, () => !!actionsView() || (healthChecked() && !substrate()));

interface Session { csrf: string; next_seq: number; max_ttl_s: number }

/** The write was sent and no answer came back: the device may have done it, or not. */
export class NoAnswer extends Error {
  constructor() { super('The device did not answer, so it may or may not have done this. Look before you try again.'); }
}

/** One guarded owner write (same Origin, per-session CSRF, strictly increasing seq — ADR 0053). */
export async function post<T = { ok: boolean; refused?: string }>(path: string, fields: Record<string, string>): Promise<T> {
  const s = await fetchJson<Session>('/api/session');
  const body = new URLSearchParams({ ...fields, seq: String(s.next_seq) });
  const r = await fetch(path, { method: 'POST', credentials: 'same-origin', headers: { 'X-HQ-CSRF': s.csrf }, body }).catch(() => { throw new NoAnswer(); });
  const j = await r.json().catch(() => { if (r.ok) throw new NoAnswer(); return { ok: false, refused: `HTTP ${r.status}` }; });
  await refreshActions();
  return j;
}

type Kind = 'ack' | 'hold_ip' | 'isolate' | 'shield_allow' | 'shield_pause';
type Result = { ok: boolean; refused?: string };

/** Why something that the owner wanted was not done, in words the page can show. Every write reads the session first, so a read that
 *  failed means that nothing was sent. Any other error has a sentence of its own. */
export function whyFailed(e: unknown): string {
  const m = e instanceof Error ? e.message : String(e);
  if (!(e instanceof NotRead)) return m;
  if (/ HTTP 401$/.test(m)) return 'Your sign-in has ended, so nothing was done. Sign in again.';
  return `Nothing was done: the device cannot be reached (${m}).`;
}
/** A click must always end in words: a write that throws becomes a refusal with the reason. */
export const said = (w: Promise<Result>): Promise<Result & { failed?: boolean }> => w.catch((e) => ({ ok: false, failed: true, refused: whyFailed(e) }));
export const refusal = (r: Result & { failed?: boolean }): string => (r.failed ? r.refused! : refusedText(r.refused, 'Refused by the device'));

/** Run one action. `ownerKey` is required for isolate / shield_allow (re-authentication). */
export function runAction(kind: Kind, target: string, ttlS: number, reason: string, ownerKey?: string) {
  const f: Record<string, string> = { kind, target, ttl: String(ttlS), reason };
  if (ownerKey) f.owner_key = ownerKey;
  return said(post('/api/actions', f));
}

/** End one action now. Returns a message for the page. What lets traffic flow again is asked about first; the end of an
 *  exception in Shield only protects more. `who`: how the page names the target (`targetText`). The device takes the end without the password (`actionapi.rs`, `revoke`). */
export async function revokeAction(a: ActiveAction, who = a.target): Promise<string> {
  const opens = a.kind === 'isolate' ? { title: 'Let this device back in?', body: `${who} gets the access of its zone again, at once.` }
    : a.kind === 'hold_ip' ? { title: 'Let this address through again?', body: `Traffic between your network and ${who} flows again, at once.` } : null;
  if (opens && !(await approve({ ...opens, confirm: 'End now', destructive: true }))) return 'Cancelled.';
  const r = await said(post('/api/actions/revoke', { id: String(a.id) }));
  return r.ok ? `Ended ${a.kind.replace('_', ' ')} on ${who}.` : refusal(r);
}

/** What a hold does, and why it is not offered for a source without an IPv4 address (`actionapi.rs` refuses it: "target"). */
export const HOLD_MEANS = 'Hold internet traffic from and to this address for 1 hour (ends by itself). Traffic between two devices in your network goes on.';
export const NO_HOLD_IPV6 = 'This source uses IPv6. The device can hold IPv4 addresses only.';
/** What an isolation does (`devpolicy.rs`: quarantine until it ends), said before it is approved: a tooltip is not there on a phone. */
export const ISOLATE_MEANS = 'It stops the internet for this device, and its traffic to your other devices as far as that passes HookProbe. If it is the device that you are using now, you lose Mission Control on it until then. ';

/** Ask for a reason (and the owner key when needed), then run. */
export async function askAndRun(kind: Kind, target: string, ttlS: number): Promise<{ ok: boolean; text: string }> {
  const needsKey = kind === 'isolate' || kind === 'shield_allow' || kind === 'shield_pause';
  const what = { ack: 'Acknowledge', hold_ip: 'Hold the address', isolate: 'Isolate the device', shield_allow: 'Allow through Shield', shield_pause: 'Pause Shield' }[kind];
  const a = await approve({ title: `${what}?`, body: `${target}${ttlS ? ` · for ${Math.round(ttlS / 60)} min, then it ends by itself` : ''}. ${kind === 'hold_ip' ? 'It stops this address\'s traffic between your network and the internet. Traffic between two devices in your network goes on. ' : kind === 'isolate' ? ISOLATE_MEANS : ''}Recorded in the audit log.`, confirm: what, reason: {}, ...(needsKey ? { key: {} } : {}) });
  if (!a) return { ok: false, text: 'Cancelled.' };
  const r = await runAction(kind, target, ttlS, a.reason, needsKey ? a.key : undefined);
  return { ok: r.ok, text: r.ok ? (ttlS ? `Done: it ends by itself in ${Math.round(ttlS / 60)} min.` : 'Done.') : refusal(r) };
}

/** The same, for pages that only show the message. */
export const promptAndRun = async (kind: Kind, target: string, ttlS: number): Promise<string> => (await askAndRun(kind, target, ttlS)).text;
