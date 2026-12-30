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
 *  whether one was answered or blocked, so no sentence here says "connected".
 *  `last`: the device's seconds when it last saw one. They count from its start, not from midnight: see `ageS`. */
export interface Connection { proto: 'TCP' | 'UDP'; port: number | null; count: number | null; many: boolean; last: number | null }
/** `name`: the graph holds a name as its registered domain ("example.net" for "cdn.example.net").
 *  `askedCount`, `askedLast`: how many DNS questions this device sent for names in that domain, and its seconds at the last one. null
 *  when the answer does not carry the device's own questions. A question is counted where it comes in, whatever the answer was, and one
 *  lookup often sends two (IPv4 and IPv6). */
export interface ReachedName { name: string; inferred: boolean; asked: boolean; askedCount: number | null; askedLast: number | null }
export interface NetworkHistory {
  address: string;
  connections: Connection[];
  names: ReachedName[];
  /** False when the device could not say which of its network's devices the detection was about (a source on the internet, or a
   *  record older than every lease). Then the graph was not asked, and nothing here says what it holds. */
  named: boolean;
  /** False when the device answered and its graph server did not: then nothing here says what is held. Always true when
   *  `named` is false: the graph server is not asked then, so it cannot have failed to answer, whatever the numbers say. */
  answered: boolean;
  /** Other devices on this network that started a connection to the same address; null = not known. */
  others: number | null;
  /** False when the device could not give everything it holds. */
  complete: boolean;
  /** The device's own sentence when it holds nothing ("no network history kept for this period"). */
  note: string;
  /** The device's seconds when it answered, where the answer gives them (`now_s`, asked for as K8 part 6). null today. */
  now: number | null;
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
    connections.push({ proto: k.endsWith('tcp') ? 'TCP' : 'UDP', port: num(e.port), count: num(e.count), many: k.startsWith('many'), last: num(e.last_s) });
  }
  // the device's own questions, by name: only a whole name that is on the pattern can be matched to a name below
  const questions = new Map<string, { count: number | null; last: number | null }>();
  for (const e of arr(r.asked)) {
    if (e.kind !== 'asked' || typeof e.name !== 'string' || !NAME.test(e.name) || e.name_cut === true || questions.has(e.name)) continue;
    questions.set(e.name, { count: num(e.count), last: num(e.last_s) });
  }
  const names: ReachedName[] = [];
  for (const e of arr(r.names)) {
    if (typeof e.name !== 'string' || !NAME.test(e.name) || e.name_cut === true) continue;
    if (e.class !== 'observed' && e.class !== 'inferred') continue;
    const had = names.find((n) => n.name === e.name);
    const inferred = e.class === 'inferred';
    const q = questions.get(e.name);
    if (had) { had.inferred &&= inferred; had.asked ||= e.asked === true; } else names.push({ name: e.name, inferred, asked: e.asked === true, askedCount: q?.count ?? null, askedLast: q?.last ?? null });
  }
  return {
    address: r.address, connections, names, named: r.device !== null, answered: num(r.total) !== null || r.device === null, others: num(r.others),
    complete: r.complete === true,
    note: typeof r.note === 'string' ? r.note.slice(0, 160) : '',
    now: num(r.now_s),
  };
}

/** The device counts in 16 bits and stops there, so this number means "that often or more". */
export const COUNT_FULL = 65535;

/** "12 times" · "once" · "65535 times or more" · '' when the device gave no count. */
const often = (n: number | null): string => (!n ? '' : n >= COUNT_FULL ? `${COUNT_FULL} times or more` : n > 1 ? `${n} times` : 'once');
/** ", last at 19:02" · ", at 19:02" for a single one · '' when no time can be said. */
const lastAt = (n: number | null, at: string): string => (!at ? '' : n === 1 ? `, at ${at}` : `, last at ${at}`);

/** "TCP port 443, 12 times, last at 19:02" · "UDP, many ports". `at`: the time of the last one, where it can be said. */
export function connectionText(c: Connection, at = ''): string {
  const where = c.many ? `${c.proto}, many ports` : c.port === null ? c.proto : `${c.proto} port ${c.port}`;
  return where + (c.count ? `, ${often(c.count)}` : '') + lastAt(c.count, at);
}

/** The device's seconds now, from `GET /api/graph` (`feed.since_s`): the same counter as a record's `last_s`. null when it is not there. */
export function parseGraphClock(raw: unknown): number | null {
  return num(obj(obj(raw).feed).since_s);
}

/** The graph drops what it has not seen for 7 days and sweeps once an hour, so nothing it holds is older than this. */
const HELD_S = 7 * 86400 + 3600 + 60;

/**
 * How many seconds before `now` the device last saw a record. Both count from the device's start. null when that cannot
 * be said: no clock, a clock from after a restart (it is then behind the record), or an age the graph cannot hold.
 */
export function ageS(last: number | null, now: number | null): number | null {
  if (last === null || now === null || now < last || now - last > HELD_S) return null;
  return now - last;
}

/** "19:02", with the date on another day than today. To the minute, because it is worked out from an age in whole seconds. */
export function minuteText(ts: number, today = Date.now() / 1000): string {
  const d = new Date(ts * 1000), ref = new Date(today * 1000);
  const p = (n: number) => String(n).padStart(2, '0');
  const time = `${p(d.getHours())}:${p(d.getMinutes())}`;
  return d.toDateString() === ref.toDateString() ? time : `${d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })} ${time}`;
}

/** What a count is, said once under the rows. */
export const STARTED_NOTE = 'Counted when the first packet was sent, before any decision. Whether it was answered or blocked is not held here.';

/** How a name is known, in the owner's words. `at`: the time of the device's last question for it, where it can be said. */
export function nameText(n: ReachedName, at = ''): string {
  const how = n.inferred ? 'inferred from a DNS answer, not confirmed by the connection' : 'named by the connection itself';
  if (!n.asked) return how;
  if (!n.askedCount) return `${how}; this device asked for it${lastAt(null, at)}`;
  return `${how}; this device asked for ${n.askedCount === 1 ? 'a name' : 'names'} in this domain ${often(n.askedCount)}${lastAt(n.askedCount, at)}`;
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
