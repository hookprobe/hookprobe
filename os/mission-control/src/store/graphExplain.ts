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
  /** The device's number in the graph now, for `/api/graph/walk?dev=`; null when the graph does not know the device. */
  device: number | null;
  address: string;
  connections: Connection[];
  names: ReachedName[];
  /** False when the device could not say which of its network's devices the detection was about (a source on the internet, or a
   *  record older than every lease). Then the graph was not asked, and nothing here says what it holds. A device that is named
   *  (`mac`) and has no number in the graph is named all the same: the graph holds nothing about it, and the device says so. */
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
const slotOf = (v: unknown): number | null => { const n = num(v); return n !== null && n <= 255 ? n : null; };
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
    // `mac` says whether the device could name it; without that key the graph's number is all there is to go by.
    device: slotOf(r.device), address: r.address, connections, names, named: 'mac' in r ? typeof r.mac === 'string' : r.device !== null, answered: num(r.total) !== null || r.device === null, others: num(r.others),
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

/** Parts of a walk that are asked for. The device's longest walk so far, 874 records, came in two. */
export const WALK_PARTS = 8;

/** What the graph holds of one device, all of it: names it tried, names it only asked for, and addresses without a name. */
export interface Reached {
  /** It asked for the name and started a connection to an address of that name (`STARTED_NOTE`: whether it was answered is not held). The strongest way the name is known. */
  reached: ReachedName[];
  /** It started a connection to an address that has this name, and did not ask for the name. Another device may have brought the name. */
  notAsked: ReachedName[];
  /** It asked, and no connection to an address of that name is held. */
  onlyAsked: string[];
  /** Addresses it started connections to, and how many of them have no name that can be shown. */
  addresses: number;
  unnamed: number;
  /** False when a part did not come: then every number here is "at least". */
  complete: boolean;
}

/**
 * The parts of `GET /api/graph/walk?dev=<n>&from=<k>` as one picture, or null when no part was answered.
 * An `answered` edge belongs to no device: it says that the address has the name, not that this device used the name.
 */
export function reachedFrom(parts: unknown[]): Reached | null {
  const names = new Map<string, ReachedName>();
  const asked = new Set<string>(), addresses = new Set<string>(), named = new Set<string>();
  let last: Record<string, unknown> | null = null;
  const id = (v: unknown): string => (typeof v === 'string' && /^[0-9a-f]{1,16}$/.test(v) ? v : '');
  for (const part of parts.map(obj)) {
    if (num(part.total) === null || !Array.isArray(part.edges)) break;
    last = part;
    for (const e of arr(part.edges)) {
      const to = id(e.to);
      if (!to) continue;
      if (e.hop === 'own' && (e.kind === 'tcp' || e.kind === 'udp' || e.kind === 'many_tcp' || e.kind === 'many_udp')) addresses.add(to);
      if (typeof e.name !== 'string' || !NAME.test(e.name) || e.name_cut === true) continue;
      if (e.hop === 'own' && e.kind === 'asked') asked.add(e.name);
      if (e.kind !== 'answered' || (e.class !== 'observed' && e.class !== 'inferred')) continue;
      named.add(to);
      const had = names.get(e.name), inferred = e.class === 'inferred', ask = e.hop === 'named_asked';
      if (had) { had.inferred &&= inferred; had.asked ||= ask; } else names.set(e.name, { name: e.name, inferred, asked: ask, askedCount: null, askedLast: null });
    }
  }
  if (!last) return null;
  const all = [...names.values()].sort((a, b) => Number(a.inferred) - Number(b.inferred) || (a.name < b.name ? -1 : 1));
  return {
    reached: all.filter((n) => n.asked), notAsked: all.filter((n) => !n.asked),
    onlyAsked: [...asked].filter((n) => !names.has(n)).sort(),
    addresses: addresses.size, unnamed: [...addresses].filter((a) => !named.has(a)).length,
    complete: last.complete === true && last.next === null,
  };
}

/** Where the next part of a walk begins, or null: that was the last one, or the answer makes no sense (it must go forward). */
export function nextPart(raw: unknown, from: number): number | null {
  const next = num(obj(raw).next);
  return next !== null && next > from ? next : null;
}

const count = (n: number, one: string, many: string) => (n === 1 ? `one ${one}` : `${n} ${many}`);

/** "This device started connections to 12 addresses. For 3 of them no name is known." */
export function addressesText(r: Reached): string {
  if (r.addresses === 0) return r.complete ? 'No connection started by this device is held.' : 'No connection started by this device was in the part that came.';
  const what = `This device started connections to ${r.complete ? '' : 'at least '}${count(r.addresses, 'address', 'addresses')}.`;
  if (r.unnamed === 0) return what;
  if (!r.complete) return what;   // a name may be in the part that did not come
  return `${what} ${r.addresses === 1 ? 'No name is known for it.' : r.unnamed === r.addresses ? 'No name is known for any of them.' : `For ${r.unnamed} of them no name is known.`}`;
}

/** `/api/capabilities` states it where `GET /api/graph/users` is there. */
export const USERS_CAP = 'graph_users';

/** One device that used an address or asked for a name. `mac`: null when the device cannot say any more which one it was. */
export interface AddressUser { device: number; mac: string | null; how: string; count: number | null; last: number | null }
/** The name's own lookups: a device that asked for it did not have to connect. */
export interface NameUsers { name: string; inferred: boolean; users: AddressUser[] }
export interface AddressUsers {
  connected: AddressUser[];
  names: NameUsers[];
  /** False when a list was cut, a name cannot be shown, or a part of the graph did not answer. */
  complete: boolean;
  now: number | null;
}

const MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;
/** null: this list was not answered. The newest first. */
function usersOf(raw: Record<string, unknown>, asked: boolean): { users: AddressUser[]; all: boolean } | null {
  const total = num(raw.users_total);
  if (total === null || !Array.isArray(raw.users)) return null;
  const users: AddressUser[] = [];
  for (const u of arr(raw.users)) {
    const device = slotOf(u.device), how = Array.isArray(u.how) ? u.how : [];
    const ways = asked ? how.filter((x) => x === 'asked') : how.filter((x) => x === 'tcp' || x === 'udp').map((x) => String(x).toUpperCase());
    if (device === null || ways.length === 0 || users.some((x) => x.device === device)) continue;
    users.push({ device, mac: typeof u.mac === 'string' && MAC.test(u.mac) ? u.mac : null, how: asked ? '' : ways.join(' and '), count: num(u.count), last: num(u.last_s) });
  }
  return { users: users.sort((a, b) => (b.last ?? -1) - (a.last ?? -1)), all: users.length === total };
}

/** `GET /api/graph/users?address=`: which devices of this network used the address, and which asked for a name it was reached under.
 *  null when the graph did not say who connected: then nothing here may say "no device". */
export function parseUsers(raw: unknown): AddressUsers | null {
  const r = obj(raw), own = usersOf(r, false);
  if (!own) return null;
  let complete = r.complete === true && own.all;
  const names: NameUsers[] = [];
  for (const n of arr(r.names)) {
    const list = usersOf(n, true);
    if (!list || typeof n.name !== 'string' || !NAME.test(n.name) || n.name_cut === true || (n.class !== 'observed' && n.class !== 'inferred')) { complete = false; continue; }
    complete &&= list.all;
    names.push({ name: n.name, inferred: n.class === 'inferred', users: list.users });
  }
  return { connected: own.users, names, complete, now: num(r.now_s) };
}

/** "TCP, 12 times, last at 19:02" · for a question for a name: "3 times, last at 19:02". '' when nothing can be said. */
export function userText(u: AddressUser, at = ''): string {
  const parts = [u.how, often(u.count)].filter(Boolean).join(', ') + lastAt(u.count, at);
  return parts.replace(/^, /, '');
}
