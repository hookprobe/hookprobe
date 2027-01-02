// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * outgoing — what a server on the internet tried to connect to by itself (`GET /api/graph/outgoing`, ADR 0089
 * Amendment A8.7), turned into plain sentences.
 *
 * The answer is read defensively. A record that cannot be read is never dropped in silence: the answer then counts as not
 * complete, and only a complete answer may say that nothing was out of order.
 *
 * Shown only where `/api/capabilities` states `graph_outgoing` (a build with the route).
 */
import { isAddress } from './signIns.ts';

export const OUTGOING_CAP = 'graph_outgoing';
export const OUTGOING_PATH = '/api/graph/outgoing';

/** Times are wall-clock seconds, or 0 when the device had no clock. `port` 0: none, or several (`ports`). */
export interface Tried { address: string; protocol: string; port: number; ports: boolean; purpose: string; expected: boolean; count: number; first: number; last: number; session: string; source: string }
export interface OutgoingView { odd: Tried[]; expected: Tried[]; since: number; complete: boolean }

const PURPOSES: Record<string, string> = {
  time: 'The time', address: 'Its own address', alert: 'Your alert hook', log: 'Your log server', update: 'Updates', program: 'An installed program',
};
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' ? (v as Record<string, unknown>) : {});
const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0);
/** IPv6 as the device writes it: hexadecimal groups and colons. It is text on a page, never a link or a request. */
const address = (v: unknown): string => (isAddress(v) || (typeof v === 'string' && v.includes(':') && /^[0-9a-f:]{2,39}$/.test(v)) ? v : '');

function record(raw: unknown): Tried | null {
  const r = obj(raw);
  const port = num(r.port);
  const protocol = typeof r.protocol === 'string' && /^(tcp|udp|icmp|unread|ip-\d{1,3})$/.test(r.protocol) ? r.protocol : '';
  const purpose = typeof r.purpose === 'string' && Object.hasOwn(PURPOSES, r.purpose) ? r.purpose : '';
  if (!protocol || port > 65_535 || num(r.count) < 1 || typeof r.expected !== 'boolean') return null;
  // expected without a reason that is known here: shown, but not as allowed
  const expected = r.expected && purpose !== '';
  const t = (v: unknown) => (r.clock === true ? num(v) : 0);
  return {
    address: address(r.address), protocol, port, ports: port === 0 && (protocol === 'tcp' || protocol === 'udp'), purpose: expected ? purpose : '', expected,
    count: num(r.count), first: t(r.first), last: t(r.last),
    session: expected && typeof r.session === 'string' && /^[0-9a-f]{8}$/.test(r.session) ? r.session : '', source: expected ? address(r.source) : '',
  };
}

export function parseOutgoing(raw: unknown): OutgoingView | null {
  const r = obj(raw);
  if (!Array.isArray(r.records)) return null;
  const all = r.records.map(record);
  const good = all.filter((x): x is Tried => x !== null);
  return {
    odd: good.filter((x) => !x.expected), expected: good.filter((x) => x.expected),
    since: r.clock === true ? num(r.since) : 0, complete: r.complete === true && good.length === all.length,
  };
}

/** "203.0.113.66, port 443" · "203.0.113.66, several ports" · "something that could not be read". */
export function whereText(t: Tried): string {
  if (t.protocol === 'unread') return 'something that could not be read';
  const a = t.address || 'an address that is no longer known';
  if (t.port) return `${a}, port ${t.port}${t.protocol === 'udp' ? ' (UDP)' : ''}`;
  if (t.ports) return `${a}, several ports`;
  return t.protocol === 'icmp' ? `${a}, with a ping` : `${a}, by another kind of connection (${t.protocol.replace('ip-', 'IP protocol ')})`;
}
const times = (n: number): string => (n === 1 ? 'once' : `${n.toLocaleString('en-US')} times`);

export const oddText = (t: Tried): string => (t.protocol === 'unread' ? `Sent ${whereText(t)}, ${times(t.count)}` : `Tried ${whereText(t)}, ${times(t.count)}`);
export const expectedText = (t: Tried): string => `${PURPOSES[t.purpose]}: ${whereText(t)}, ${times(t.count)}`;
/** Purposes that are always somebody's setting. Without a session it was read from the disk at a start, so nobody knows who made it. */
const SETTINGS = ['alert', 'log', 'program'];
/** Who made the setting behind it. Empty for a part of heqk. */
export const setByText = (t: Tried): string =>
  !t.session ? (SETTINGS.includes(t.purpose) ? 'Who set it is not known, for example because the server has restarted since' : '') : `Set in session ${t.session}, ${t.source ? `signed in from ${t.source}` : 'from a place that is no longer known'}`;

/** The one sentence at the top. It says that all is well only for a complete answer. */
export function summary(v: OutgoingView): string {
  if (v.odd.length === 1) return 'One place that nothing on this server had allowed.';
  if (v.odd.length > 1) return `${v.odd.length} places that nothing on this server had allowed.`;
  if (!v.complete) return 'This list is not complete, so nobody can say that everything was allowed.';
  return v.expected.length ? 'Only places that are allowed.' : 'It has not tried to connect to anything yet.';
}
