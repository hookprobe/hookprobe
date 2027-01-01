// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/** accessRecord — `GET /api/access` (heqk `access.rs`): sign-ins, wrong keys, refusals and changes since the last start. */
import { fetchJson } from './api';
import { isUnsynced } from './story';

export interface AccessRow {
  what: string;
  src_ip: string | null;
  op: string;
  why: string;
  /** Epoch seconds; small when the device's clock was not set. */
  first: number;
  last: number;
  count: number;
}

/** `null`: the answer is not an access record. */
export async function fetchAccess(): Promise<AccessRow[] | null> {
  // 128: all rows the device keeps.
  const v = await fetchJson<{ rows?: unknown }>('/api/access?limit=128');
  return Array.isArray(v?.rows) ? (v.rows as AccessRow[]) : null;
}

const WHAT: Record<string, string> = {
  signed_in: 'Signed in',
  signed_out: 'Signed out',
  session_moved: 'A session was used from another address',
  key_refused: 'Wrong device password',
  slowed_down: 'Told to wait after too many tries',
  denied: 'Refused',
  // Every request that may change something and was not refused: also a plan that was only looked at (`outcome` in access.rs).
  changed: 'Accepted',
};
export const whatText = (what: string) => (Object.hasOwn(WHAT, what) ? WHAT[what] : 'Another event');

const OPS: [RegExp, string][] = [
  [/^\/api\/actions(\/|$)/, 'an action'],
  [/^\/api\/owner-rules(\/|$)/, 'one of your rules'],
  [/^\/api\/(owner-key|new-devices|alert-hook|config\/(confirm|rollback))$/, 'a setting'],
  [/^\/api\/upload(\/|$)/, 'an upload'],
  [/^\/api\/login$/, 'a sign-in'],
  [/^\/api\/logout$/, 'a sign-out'],
];
/** What a request was about; nothing where `what` has said it. */
export const opText = (what: string, op: string) => what === 'signed_in' || what === 'signed_out' ? '' : OPS.find(([re]) => re.test(op))?.[1] ?? op;

const when = (s: number) =>
  isUnsynced(s) ? 'before the clock was set' : new Date(s * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'medium' });

export function whenText(first: number, last: number): string {
  const a = when(first);
  const b = when(last);
  return a === b ? a : `first ${a}, last ${b}`;
}
