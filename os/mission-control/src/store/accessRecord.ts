// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/** accessRecord — `GET /api/access` (heqk `access.rs`): sign-ins, wrong keys, refusals and changes since the last start. */
import { fetchJson } from './api';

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
  key_refused: 'Wrong key',
  slowed_down: 'Slowed down after too many tries',
  denied: 'Refused',
  changed: 'Changed',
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
export const opText = (op: string) => OPS.find(([re]) => re.test(op))?.[1] ?? op;

/** Earlier than September 2020: the device counted from an unset clock. */
const CLOCK_SET = 1_600_000_000;
const when = (s: number) =>
  s < CLOCK_SET ? 'before the clock was set' : new Date(s * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'medium' });

export function whenText(first: number, last: number): string {
  const a = when(first);
  const b = when(last);
  return a === b ? a : `first ${a}, last ${b}`;
}
