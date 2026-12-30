// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * graphExplain — what the evidence graph holds about one detection's device and destination
 * (`GET /api/graph/explain?det=<sequence>`, ADR 0089 Amendment A4), turned into plain sentences.
 *
 * The route's answer is read defensively: a field that is missing or off its list is left out, never
 * guessed. A name is shown only when the device gave one. An `inferred` name is always said to be
 * inferred (ADR 0089 D2): it is a hint, not a fact.
 *
 * Shown only where `/api/capabilities` states `graph_explain` (a build with the route).
 */
export const EXPLAIN_CAP = 'graph_explain';

/** `port`, `count`: null when the device did not give it. A count is of connections started: the device counts the first packet
 *  (a TCP SYN, or the first packet of a UDP flow after 120 s of silence) where it comes in, before any decision. It does not hold
 *  whether one was answered or blocked, so no sentence here says "connected". */
export interface Connection { proto: 'TCP' | 'UDP'; port: number | null; count: number | null; many: boolean }
export interface ReachedName { name: string; inferred: boolean; asked: boolean }
export interface NetworkHistory {
  address: string;
  connections: Connection[];
  names: ReachedName[];
  /** False when the device could not say which of its network's devices the detection was about (a source on the internet, or a
   *  record older than every lease). Then the graph was not asked, and nothing here says what it holds. */
  named: boolean;
  /** False when the device answered and its graph server did not: then nothing here says what is held. */
  answered: boolean;
  /** Other devices on this network that started a connection to the same address; null = not known. */
  others: number | null;
  /** False when the device could not give everything it holds. */
  complete: boolean;
  /** The device's own sentence when it holds nothing ("no network history kept for this period"). */
  note: string;
}

const obj = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' ? (v as Record<string, unknown>) : {});
const arr = (v: unknown): Record<string, unknown>[] => (Array.isArray(v) ? v.map(obj) : []);
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : null);
const NAME = /^[a-z0-9._-]{1,253}$/;
const ADDR = /^\d{1,3}(\.\d{1,3}){3}$/;

/** `det:heqk:<n>` → n, as the route takes it. null for anything else. */
export function detSequence(id: string): number | null {
  const m = /^det:heqk:(\d{1,15})$/.exec(id);
  return m ? Number(m[1]) : null;
}

/** The route's answer, or null when it names no address (nothing to say about). */
export function parseExplain(raw: unknown): NetworkHistory | null {
  const r = obj(raw);
  if (typeof r.address !== 'string' || !ADDR.test(r.address)) return null;
  const connections: Connection[] = [];
  for (const e of arr(r.connections)) {
    const k = e.kind;
    if (k !== 'tcp' && k !== 'udp' && k !== 'many_tcp' && k !== 'many_udp') continue;
    connections.push({ proto: k.endsWith('tcp') ? 'TCP' : 'UDP', port: num(e.port), count: num(e.count), many: k.startsWith('many') });
  }
  const names: ReachedName[] = [];
  for (const e of arr(r.names)) {
    if (typeof e.name !== 'string' || !NAME.test(e.name) || e.name_cut === true) continue;
    if (e.class !== 'observed' && e.class !== 'inferred') continue;
    const had = names.find((n) => n.name === e.name);
    const inferred = e.class === 'inferred';
    if (had) { had.inferred &&= inferred; had.asked ||= e.asked === true; } else names.push({ name: e.name, inferred, asked: e.asked === true });
  }
  return {
    address: r.address, connections, names, named: r.device !== null, answered: num(r.total) !== null, others: num(r.others),
    complete: r.complete === true,
    note: typeof r.note === 'string' ? r.note.slice(0, 160) : '',
  };
}

/** The device counts in 16 bits and stops there, so this number means "that often or more". */
export const COUNT_FULL = 65535;

/** "TCP port 443, 12 times" · "UDP, many ports". */
export function connectionText(c: Connection): string {
  const where = c.many ? `${c.proto}, many ports` : c.port === null ? c.proto : `${c.proto} port ${c.port}`;
  if (!c.count) return where;
  if (c.count >= COUNT_FULL) return `${where}, ${COUNT_FULL} times or more`;
  return c.count > 1 ? `${where}, ${c.count} times` : `${where}, once`;
}

/** What a count is, said once under the rows. */
export const STARTED_NOTE = 'Counted when the first packet was sent, before any decision. Whether it was answered or blocked is not held here.';

/** How a name is known, in the owner's words. */
export function nameText(n: ReachedName): string {
  const how = n.inferred ? 'inferred from a DNS answer, not confirmed by the connection' : 'named by the connection itself';
  return n.asked ? `${how}; this device asked for it` : how;
}

/** One sentence on how common the destination is here. */
export function othersText(others: number | null): string {
  if (others === null) return 'How many other devices on this network started a connection to this address is not known.';
  if (others === 0) return 'No other device on this network started a connection to this address.';
  return others === 1 ? 'One other device on this network also started a connection to this address.' : `${others} other devices on this network also started a connection to this address.`;
}

/** The detections worth asking about: the newest first, at most `max`. A later one has a higher number, in whatever order they come. */
export function sequencesToAsk(related: string[], max = 3): number[] {
  const all = related.map(detSequence).filter((n): n is number => n !== null);
  return [...new Set(all)].sort((a, b) => b - a).slice(0, max);
}
