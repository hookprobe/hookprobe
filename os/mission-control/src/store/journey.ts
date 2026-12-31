// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * journey — the pure logic behind "Follow the packet" (/investigate/trace).
 * Design: docs/design/follow-the-packet.md. Evidence classes: ADR 0089.
 *
 * No Solid, no fetch, no DOM: `node --test` covers it (tests/unit/journey.test.ts).
 *
 * The rules this file keeps:
 *   1. A step has the class its writer gave it. What THIS PAGE joins together is Inferred or Unknown, never more.
 *   2. An Inferred and an Observed record of the same step stay two records; nothing is promoted in place.
 *   3. A record seen twice counts once; a record that arrives late takes its place in time.
 *   4. A step without a time of its own says so. It never borrows one.
 *   5. Nothing is drawn after a decision that stopped the traffic.
 */
import type { DetectionRow, DeviceRow, FlowRow, IncidentRow, Severity } from './api';
import { EARLIER_HOLDER, NAME_BASIS, NEW_LEASE_BETWEEN, holderAt, named, oneHolder } from './deviceNames.ts';
import { CLASS_TEXT, parseRuleMsg } from './explain.ts';
import { refusalId } from './routes.ts';
import { sourceText, standIn } from './sourceName.ts';

/** The four classes of ADR 0089, and `unknown`: no record at all. `unknown` is drawn as a gap and is never a graph edge. */
export type Evidence = 'verified' | 'observed' | 'declared' | 'inferred' | 'unknown';
export const EVIDENCE: Record<Evidence, { word: string; icon: string; line: string }> = {
  verified: { word: 'Verified', icon: 'check', line: 'Seen, and the record was checked.' },
  observed: { word: 'Observed', icon: 'seen', line: 'Seen by the source named here.' },
  declared: { word: 'Declared', icon: 'declared', line: 'Stated in the configuration, not seen in traffic.' },
  inferred: { word: 'Inferred', icon: 'inferred', line: 'Concluded from other records. Nobody saw it.' },
  unknown: { word: 'Not seen', icon: 'unknown', line: 'There is no record of this step.' },
};
export const EVIDENCE_ORDER: Evidence[] = ['verified', 'observed', 'declared', 'inferred', 'unknown'];
const RANK: Record<Evidence, number> = { verified: 4, observed: 3, declared: 2, inferred: 1, unknown: 0 };
const seenClass = (e: Evidence) => e === 'verified' || e === 'observed';

export type NodeKind = 'device' | 'interface' | 'gateway' | 'check' | 'translate' | 'link' | 'node' | 'lookup' | 'router' | 'gap' | 'outside' | 'destination';
export const KIND_TEXT: Record<NodeKind, string> = {
  device: 'Device', interface: 'Interface', gateway: 'Gateway', check: 'Security check', translate: 'Address change', link: 'Outside link',
  node: 'HookProbe node', lookup: 'Name lookup', router: 'Router', gap: 'Not seen', outside: 'Outside address', destination: 'Destination',
};

export interface PathNode {
  id: string;
  kind: NodeKind;
  title: string;
  sub?: string;
  facts?: [string, string][];
  /** Nodes of one group fold into one box (the steps inside this gateway). */
  group?: string;
  /** 0 = the path taken; 1 and up = another path, drawn beside it. */
  lane?: number;
  /** The traffic stopped here: by a decision (`blocked`) or without one (`dropped`). */
  stop?: 'blocked' | 'dropped';
  /** How serious the rule behind this box is, as its record says. */
  severity?: Severity;
  /** Address to look up in the device's evidence graph (`/api/evidence/graph?node=`). */
  graphId?: string;
}

export interface PathEvent {
  /** The supporting record's id on the device. One record may support several steps. */
  id: string;
  /** Epoch seconds, or null when the record has no time for this step. */
  ts: number | null;
  from: string;
  to: string;
  verb: string;
  evidence: Evidence;
  /** 0–1 as the writer reported it; null = not reported. */
  confidence: number | null;
  /** Who recorded it. */
  source: string;
  /** Why the step is drawn. */
  why: string;
  /** Another path that exists but was not the one taken. */
  alt?: boolean;
}

export interface Related { id: string; label: string; ts: number; evidence: Evidence; why: string }

/** `hookprobe.path/1`: what a journey is built from. Live rows and demo data both become this. */
export interface PathDoc {
  format: 'hookprobe.path/1';
  id: string;
  mode: 'live' | 'demo';
  title: string;
  proto: string;
  source: string;
  destination: string;
  nodes: PathNode[];
  /** In the order they arrived, which need not be the order they happened. */
  events: PathEvent[];
  related?: Related[];
  incidentId?: string | null;
  /** In words, when the device gives no time for the last packet. */
  lastSeenText?: string;
  /** One plain sentence about the limits of this trace. */
  note?: string;
}

export type End = 'answered' | 'sent' | 'blocked' | 'dropped' | 'unknown';
export const END_TEXT: Record<End, { word: string; line: string }> = {
  answered: { word: 'Answered', line: 'Something came back on this connection. It can be data or a refusal.' },
  sent: { word: 'No answer seen', line: 'No answer has been counted on this connection. That alone does not say where it stopped: each step says how far it was seen.' },
  blocked: { word: 'Blocked here', line: 'A security decision on this device ended the journey.' },
  dropped: { word: 'Dropped here', line: 'It went over a limit on this device, so it was discarded. The limit does not say whether it was an attack.' },
  unknown: { word: 'End not seen', line: 'No record says how this ended.' },
};

export interface Step {
  id: string;
  from: string;
  to: string;
  verb: string;
  evidence: Evidence;
  confidence: number | null;
  ts: number | null;
  source: string;
  why: string;
  /** Ids of the records behind this step, of its own class. */
  records: string[];
  /** Weaker records of the same step, kept as they were written. */
  weaker: PathEvent[];
  alt: boolean;
  /** Runs against the direction of travel (an answer). */
  back: boolean;
}

export interface Journey {
  id: string;
  mode: 'live' | 'demo';
  title: string;
  proto: string;
  source: string;
  destination: string;
  nodes: PathNode[];
  /** In time order; steps without a time stay next to the step before them on the path. */
  steps: Step[];
  firstSeen: number | null;
  lastSeen: number | null;
  lastSeenText?: string;
  end: End;
  /** The node the journey ends at. */
  endNode: string | null;
  counts: Record<Evidence, number>;
  /** Steps on the path taken (other paths are not counted). */
  total: number;
  seen: number;
  duplicates: number;
  late: number;
  related: Related[];
  incidentId: string | null;
  note?: string;
}

/** Boxes that only a path through a stop leads to: nothing is drawn there, however many steps past the stop they are. */
function afterStop(doc: PathDoc, stops: ReadonlySet<string>): Set<string> {
  if (!stops.size || !doc.nodes.length) return new Set();
  const walk = (from: string[], pastStops: boolean) => {
    const seen = new Set(from), queue = [...from];
    while (queue.length) {
      const n = queue.shift()!;
      if (!pastStops && stops.has(n)) continue;
      for (const e of doc.events) if (!e.alt && e.from === n && !seen.has(e.to)) { seen.add(e.to); queue.push(e.to); }
    }
    return seen;
  };
  const free = walk([doc.nodes[0].id], false);
  return new Set([...walk([...stops], true)].filter((n) => !free.has(n) && !stops.has(n)));
}

/** Build the view of one journey from its records. */
export function buildJourney(doc: PathDoc): Journey {
  const at = new Map(doc.nodes.map((n, i) => [n.id, i]));
  const stops = new Set(doc.nodes.filter((n) => n.stop).map((n) => n.id));
  const past = afterStop(doc, stops);
  const have = new Set<string>();
  let duplicates = 0, late = 0, newest = -Infinity;
  const times: number[] = [];
  const pairs = new Map<string, PathEvent[]>();
  for (const e of doc.events) {
    if (!at.has(e.from) || !at.has(e.to) || e.from === e.to) continue;
    if (!e.alt && (stops.has(e.from) || past.has(e.from))) continue;  // rule 5
    const key = `${e.id}|${e.from}>${e.to}|${e.evidence}`;
    if (have.has(key)) { duplicates += 1; continue; }                // rule 3
    have.add(key);
    if (e.ts !== null) {
      times.push(e.ts);
      if (e.ts < newest) late += 1;
      else newest = e.ts;
    }
    const pair = `${e.from}>${e.to}`;
    pairs.set(pair, [...(pairs.get(pair) ?? []), e]);
  }

  const steps: Step[] = [];
  for (const [pair, evs] of pairs) {
    const best = evs.reduce((a, b) => (RANK[b.evidence] > RANK[a.evidence] ? b : a)).evidence;
    const own = evs.filter((e) => e.evidence === best).sort((a, b) => (a.ts ?? Infinity) - (b.ts ?? Infinity));
    const e = own[0];
    steps.push({
      id: `${pair}:${best}`, from: e.from, to: e.to, verb: e.verb, evidence: best, confidence: e.confidence, ts: e.ts,
      source: e.source, why: e.why, records: [...new Set(own.map((x) => x.id))], weaker: evs.filter((x) => x.evidence !== best), // rule 2
      alt: own.every((x) => !!x.alt), back: at.get(e.to)! < at.get(e.from)!,
    });
  }

  // Path order first; a step with no time sorts with the time of the step before it but keeps `ts: null` (rule 4).
  // An answer comes after the way out, wherever its boxes stand.
  steps.sort((a, b) => Number(a.back) - Number(b.back) || at.get(a.from)! - at.get(b.from)! || at.get(a.to)! - at.get(b.to)!);
  let prev = -Infinity;
  const placed = steps.map((s, i) => { prev = s.ts ?? prev; return { s, i, t: prev }; });
  placed.sort((a, b) => (a.t === b.t ? 0 : a.t - b.t) || a.i - b.i);
  const ordered = placed.map((p) => p.s);

  const main = ordered.filter((s) => !s.alt);
  const counts: Record<Evidence, number> = { verified: 0, observed: 0, declared: 0, inferred: 0, unknown: 0 };
  for (const s of main) counts[s.evidence] += 1;
  const reached = new Set(main.map((s) => s.to));
  const stop = doc.nodes.find((n) => n.stop && reached.has(n.id));
  const dest = doc.nodes.find((n) => n.kind === 'destination');
  const answered = main.some((s) => s.back && seenClass(s.evidence) && ['destination', 'gap'].includes(doc.nodes[at.get(s.from)!].kind));
  const lastOut = [...main].filter((s) => !s.back && seenClass(s.evidence)).pop();
  const leftHere = !!lastOut && ['link', 'node', 'router', 'gap', 'destination'].includes(doc.nodes[at.get(lastOut.to)!].kind);
  const end: End = stop ? stop.stop! : answered ? 'answered' : leftHere ? 'sent' : 'unknown';

  return {
    id: doc.id, mode: doc.mode, title: doc.title, proto: doc.proto, source: doc.source, destination: doc.destination,
    nodes: doc.nodes.filter((n) => !past.has(n.id) || ordered.some((s) => s.from === n.id || s.to === n.id)), steps: ordered,
    firstSeen: times.length ? Math.min(...times) : null, lastSeen: times.length && !doc.lastSeenText ? Math.max(...times) : null, lastSeenText: doc.lastSeenText,
    end, endNode: stop?.id ?? dest?.id ?? doc.nodes[doc.nodes.length - 1]?.id ?? null,
    counts, total: main.length, seen: main.filter((s) => seenClass(s.evidence)).length, duplicates, late,
    related: doc.related ?? [], incidentId: doc.incidentId ?? null, note: doc.note,
  };
}

/**
 * A live update of the same journey: where the timeline and the choice stand afterwards. A timeline at the end stays
 * at the end; elsewhere it stays on its step. A step whose class changed is the same place on the path, so it stays chosen.
 */
export function carry(before: Step[], after: Step[], at: number, chosen: string | null): { at: number; chosen: string | null } {
  const again = (s: Step | undefined) => (s ? after.find((x) => x.id === s.id) ?? after.find((x) => x.from === s.from && x.to === s.to) : undefined);
  const here = again(before[at]);
  const mine = before.find((s) => s.id === chosen);
  return {
    at: at >= before.length - 1 ? after.length - 1 : here ? after.indexOf(here) : Math.min(at, after.length - 1),
    chosen: mine ? again(mine)?.id ?? null : chosen,
  };
}

// ── What is on the canvas ────────────────────────────────────────────────────────────────────────

export interface ShownNode extends PathNode { inside?: number; weakInside?: number }

/** Fold every group in `folded` into one box. Steps inside it are hidden; steps that cross its edge keep their id and class. */
export function fold(j: Journey, folded: ReadonlySet<string>): { nodes: ShownNode[]; steps: Step[] } {
  const home = new Map(j.nodes.map((n) => [n.id, n.group && folded.has(n.group) ? `group:${n.group}` : n.id]));
  const nodes: ShownNode[] = [];
  for (const n of j.nodes) {
    const id = home.get(n.id)!;
    if (id === n.id) { nodes.push(n); continue; }
    if (nodes.some((x) => x.id === id)) continue;
    const mine = j.nodes.filter((x) => x.group === n.group);
    const inner = j.steps.filter((s) => home.get(s.from) === id && home.get(s.to) === id);
    const stop = mine.find((x) => x.stop);
    nodes.push({ id, kind: mine[0].kind, title: mine[0].title, sub: stop?.title, stop: stop?.stop, severity: mine.find((x) => x.severity)?.severity, group: n.group, inside: inner.length, weakInside: inner.filter((s) => !seenClass(s.evidence)).length });
  }
  const steps = j.steps
    .filter((s) => home.get(s.from) !== home.get(s.to))
    .map((s) => ({ ...s, from: home.get(s.from)!, to: home.get(s.to)! }));
  return { nodes, steps };
}

export const groupsOf = (j: Journey): string[] => [...new Set(j.nodes.map((n) => n.group).filter((g): g is string => !!g))];

/** The boxes a drawn box stands for: itself, or every box of a folded group. */
export const membersOf = (j: Pick<Journey, 'nodes'>, id: string): string[] => (id.startsWith('group:') ? j.nodes.filter((n) => `group:${n.group}` === id).map((n) => n.id) : [id]);

/** Every step before (`up`) or after (`down`) a box on the way out; for a group, without the steps inside it. Bounded by the journey's own steps. */
export function follow(j: Pick<Journey, 'steps'>, node: string | string[], way: 'up' | 'down'): Set<string> {
  const out = new Set<string>();
  const queue = Array.isArray(node) ? [...node] : [node];
  const done = new Set(queue), own = new Set(queue);
  while (queue.length) {
    const n = queue.shift()!;
    for (const s of j.steps) {
      if (s.back || (way === 'up' ? s.to : s.from) !== n || (own.has(s.from) && own.has(s.to))) continue;
      out.add(s.id);
      const next = way === 'up' ? s.from : s.to;
      if (!done.has(next)) { done.add(next); queue.push(next); }
    }
  }
  return out;
}

export interface StepFilter { classes: ReadonlySet<Evidence>; /** Seconds before the last timed step; 0 = all. */ windowS: number }
/** Whether a step passes the filter. One that does not is shown faint, never removed, so a path never looks shorter than it is. */
export function passes(j: Journey, s: Step, f: StepFilter): boolean {
  if (!f.classes.has(s.evidence)) return false;
  if (!f.windowS) return true;
  const last = Math.max(...j.steps.map((x) => x.ts ?? -Infinity));
  return s.ts !== null && s.ts >= last - f.windowS;
}

// ── Playback ─────────────────────────────────────────────────────────────────────────────────────

/** `at` = the last step reached, −1 = before the first. */
export interface Play { at: number; playing: boolean; dir: 1 | -1; speed: number }
export const SPEEDS = [0.5, 1, 2, 4];
/** Milliseconds each step stays on screen at normal speed. */
export const STEP_MS = 1000;

/** One tick. It stops by itself at either end. */
export function advance(p: Play, n: number): Play {
  const at = Math.max(-1, Math.min(n - 1, p.at + p.dir));
  return { ...p, at, playing: p.playing && (p.dir === 1 ? at < n - 1 : at > -1) };
}
/** Press play: from an end, start again at the other one. */
export function start(p: Play, n: number, dir: 1 | -1): Play {
  if (n === 0) return p;
  const at = dir === 1 && p.at >= n - 1 ? -1 : dir === -1 && p.at <= -1 ? n - 1 : p.at;
  return { ...p, at, dir, playing: true };
}

/** The step the traffic moves along when the timeline goes from `from` to `to`; null for a jump. Going back undoes the step it leaves. */
export function moved(steps: Step[], from: number, to: number): { id: string; dir: 1 | -1 } | null {
  const s = to === from + 1 ? steps[to] : to === from - 1 ? steps[from] : undefined;
  return s ? { id: s.id, dir: to > from ? 1 : -1 } : null;
}

/** Which way a step runs, in words. */
export const wayOf = (s: Pick<Step, 'alt' | 'back'>): string => (s.alt ? 'Other path' : s.back ? 'Way back' : 'Way out');

/** When a box was recorded and by which records, from the steps that touch it. */
export function seenAt(steps: Step[], node: string): { first: number | null; last: number | null; records: string[] } {
  const mine = steps.filter((s) => (s.from === node || s.to === node) && s.evidence !== 'unknown');
  const ts = mine.map((s) => s.ts).filter((x): x is number => x !== null);
  return { first: ts.length ? Math.min(...ts) : null, last: ts.length ? Math.max(...ts) : null, records: [...new Set(mine.flatMap((s) => s.records))] };
}

// ── The device's own rows → a path ───────────────────────────────────────────────────────────────

export interface LiveFacts {
  devices: (Pick<DeviceRow, 'ip'> & Partial<Pick<DeviceRow, 'mac' | 'first_seen' | 'source' | 'label' | 'mdns_name' | 'hostname' | 'mdns_model' | 'model'>>)[];
  detections: DetectionRow[];
  flows: FlowRow[];
  /** Connections the device has stopped listing since the page opened. */
  past?: KeptFlow[];
  incidents: Pick<IncidentRow, 'id' | 'device_ip'>[];
  /** This device's own address on the inside, when it reported one. */
  gatewayIp?: string;
  /** Its address on the outside NOW; it may have been another when the connection started. */
  wanIp?: string;
  /** e.g. "10.99.0.0/24": tells an inside address from an outside one. */
  lanCidr?: string;
  /** Connections refused to private networks upstream, and when (epoch seconds, this page's clock) that list was read. */
  refused?: { list: Refusal[]; at: number };
}

/** A row of `blocked` in `GET /api/lan-access`: what one device was refused, to one destination, port and protocol. */
export interface Refusal {
  /** Hardware address of the device that tried. */
  device: string;
  /** Its address at the last try. */
  src?: string;
  dst: string;
  dport: number;
  /** "tcp", "udp", "icmp" or "other". */
  proto: string;
  /** Packets, not connections. */
  count: number;
  first_seen_s_ago?: number;
  last_seen_s_ago: number;
}
export { refusalId };
const portOf = (b: Pick<Refusal, 'dport' | 'proto'>) => (b.proto === 'tcp' || b.proto === 'udp' ? b.dport : 0);
const packets = (n: number) => `${n} ${n === 1 ? 'packet' : 'packets'}`;

/** Who was refused: the name of the device with that hardware address, else the address it had, else the hardware address. */
const refusedWho = (b: Refusal, dev: Parameters<typeof named>[0]): string => named(dev)?.name ?? (b.src ? deviceName(b.src, { devices: [] }) : `Device ${b.device}`);

/** The refused connections in an answer of `/api/lan-access`; null when the device does not report them. A row that lacks a field is left out. */
export function parseRefusals(raw: unknown): Refusal[] | null {
  const list = raw && typeof raw === 'object' ? (raw as { blocked?: unknown }).blocked : null;
  if (!Array.isArray(list)) return null;
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : null);
  const out: Refusal[] = [];
  for (const x of list as (Record<string, unknown> | null)[]) {
    if (!x || typeof x !== 'object') continue;
    const last = num(x.last_seen_s_ago), count = num(x.count), dport = num(x.dport);
    if (typeof x.device !== 'string' || !x.device || typeof x.dst !== 'string' || !x.dst || typeof x.proto !== 'string' || last === null || count === null || dport === null) continue;
    out.push({ device: x.device, src: typeof x.src === 'string' && x.src ? x.src : undefined, dst: x.dst, dport, proto: x.proto, count,
      first_seen_s_ago: num(x.first_seen_s_ago) ?? undefined, last_seen_s_ago: last });
  }
  return out;
}

/** As `severityLabel` in api.ts, which cannot be loaded without Solid. */
const severityOf = (n: number): Severity => (n <= 1 ? 'critical' : n === 2 ? 'high' : n === 3 ? 'medium' : 'low');
const SEVERITY_TEXT: Record<Severity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const NOT_REPORTED = 'Not reported by this device';
const listed = (at: number) => `Last listed ${stamp(at)}`;
const bytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
export const place = (ip: string, port: number) => (ip ? `${ip}${port ? `:${port}` : ''}` : NOT_REPORTED);

export function deviceName(ip: string, f: Pick<LiveFacts, 'devices'> & Partial<Pick<LiveFacts, 'detections'>>, at?: number): string {
  return named(holderAt(f.devices, ip, at).device)?.name || sourceText(ip, standIn(ip) ? f.detections?.find((x) => x.src_ip === ip)?.src_device : undefined) || 'Unknown device';
}
/** When the oldest detection that this page holds from an address was made; undefined when it holds none. */
const oldestFrom = (ip: string, f: Pick<LiveFacts, 'detections'>): number | undefined =>
  f.detections.reduce<number | undefined>((m, d) => (d.src_ip === ip && (m === undefined || d.ts < m) ? d.ts : m), undefined);
/**
 * An address in the linked evidence. The device builds those links from every detection it keeps from that address, of any
 * age, and says of none when it was made (`mcstate.rs`, `path_parts`; read on 2026-12-31). So the address gets a device's
 * name only when the oldest of them that this page holds is not older than that device's lease. A detection that the device
 * keeps and did not send is not seen here.
 */
export const linkedEarlier = (ip: string, f: Pick<LiveFacts, 'devices' | 'detections'>): boolean => holderAt(f.devices, ip, oldestFrom(ip, f)).earlier;
export const linkedName = (ip: string, f: Pick<LiveFacts, 'devices' | 'detections'>): string => deviceName(ip, f, oldestFrom(ip, f));
/** Said of a detection from the address of a refused connection, when that address is not the refused device's now. */
const ADDRESS_MOVED = 'Whether it was the same device is not known: the device that was refused does not have this address now.';
/** What the name of a device rests on, as a row of facts; none when the device is shown under its address. */
const nameFact = (d: Parameters<typeof named>[0]): [string, string][] => { const n = named(d); return n ? [['Its name', NAME_BASIS[n.basis]]] : []; };
/**
 * The device of a record that carries its hardware address: found by that address. The address it had then can belong to
 * another device by now, so a device at that address counts only when the list gives it no hardware address.
 */
function deviceOf(mac: string, ip: string, f: Pick<LiveFacts, 'devices'>): LiveFacts['devices'][number] | undefined {
  const m = mac.toLowerCase();
  return f.devices.find((x) => x.mac?.toLowerCase() === m) ?? (ip ? f.devices.find((x) => x.ip === ip && !x.mac) : undefined);
}

/** True / false when the device reported its inside network; null when it did not. */
export function isInside(ip: string, cidr?: string): boolean | null {
  const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(cidr ?? '');
  const n = (a: string) => a.split('.').reduce((s, x) => s * 256 + Number(x), 0);
  if (!m || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return null;
  const size = 2 ** (32 - Number(m[2]));
  return Math.floor(n(ip) / size) === Math.floor(n(m[1]) / size);
}

function sourceNode(ip: string, f: LiveFacts, at?: number): PathNode {
  const v6 = standIn(ip);
  if (v6) return { id: `ip:${ip}`, kind: v6.kind === 'device' ? 'device' : 'outside', title: sourceText(ip), sub: 'IPv6', graphId: `ip:${ip}`,
    facts: [['Address', NOT_REPORTED], ['Number', `${v6.no}. The device gives an IPv6 source a number of its own; it can change with a restart.`]] };
  const inside = isInside(ip, f.lanCidr);
  const known = f.devices.some((d) => d.ip === ip);
  const kind: NodeKind = known || inside !== false ? 'device' : 'outside';
  const held = holderAt(f.devices, ip, at);
  return { id: `ip:${ip}`, kind, title: deviceName(ip, f, at), sub: ip, graphId: ip ? `ip:${ip}` : undefined,
    facts: [['Address', ip || NOT_REPORTED], ...(held.earlier ? [['Who had it then', EARLIER_HOLDER] as [string, string]] : nameFact(held.device))] };
}
function gatewayNode(f: LiveFacts): PathNode {
  return { id: 'gw', kind: 'gateway', title: 'This gateway', sub: f.gatewayIp, group: 'gateway',
    facts: [['Inside address', f.gatewayIp ?? NOT_REPORTED], ['Came in on', NOT_REPORTED]] };
}
const incidentOf = (ip: string, f: LiveFacts) => f.incidents.find((i) => i.device_ip === ip)?.id ?? null;

/**
 * The part of a path a connection row proves: translated and counted on its way out, then what came back.
 *
 * What a row does not prove (`apcore::forward4`, `nat::outbound_redirect` and `nat::lookup_or_alloc`, read on 2026-12-30): the row is
 * written after every check, so its first packet was let through. It is also written before the sending, so a failed send has a row
 * with bytes. A connection refused while it runs (a site by its name in HTTPS, a hold, a quarantine) keeps its row. And the row is one
 * for each port of the device, not for each connection. So no word here says "allowed" or "sent" of the connection.
 *
 * A ping has no port. Its row is one for each ping identifier of the device (`in_port`: "TCP/UDP src port, or ICMP echo id"), and
 * the device sends 0 where a port would be (`mcstate.rs`, `flow_row`; `nat.rs` leaves `dport` at 0). Read on 2026-12-31.
 */
function outside(row: FlowRow, f: LiveFacts, from: string, firstTs: number | null): { nodes: PathNode[]; events: PathEvent[] } {
  const src = 'Connection table';
  const dst = 'dest';   // not the address: the device can list another one for the same connection later
  const back = row.resp_bytes > 0;
  const ping = row.proto === 'icmp';
  /** What the device keeps one row for. */
  const key = ping ? 'ping identifier' : 'port';
  const nodes: PathNode[] = [
    { id: 'nat', kind: 'translate', title: 'Address translated', group: 'gateway',
      facts: [['Inside', place(row.src_ip, row.src_port)], [`Outside address and ${key}`, NOT_REPORTED], ['Way out (internet, tunnel or management)', NOT_REPORTED], ["This gateway's internet address now", f.wanIp || NOT_REPORTED]] },
    { id: 'beyond', kind: 'gap', title: 'Beyond this gateway', facts: [['Why it is empty', 'This device cannot see past its own ports.']] },
    { id: dst, kind: 'destination', title: row.dst_ip, sub: row.dst_port ? `port ${row.dst_port}` : undefined,
      facts: [['Address', row.dst_ip], ['Port', row.dst_port ? String(row.dst_port) : ping ? 'None: a ping has no port' : '—'], ['Counted on this connection', `${bytes(row.orig_bytes)} out, ${bytes(row.resp_bytes)} back`],
        ['Other addresses', `The device keeps one row for each ${key} of the sending device, not for each ${ping ? 'address' : 'connection'}. If that ${key} ${ping ? 'is used for' : 'talks to'} several places, this is one of them, and the others are not reported.`]] },
  ];
  const events: PathEvent[] = [
    { id: row.id, ts: firstTs, from, to: 'nat', verb: 'translated', evidence: 'observed', confidence: null, source: src,
      why: 'The device keeps a row for this connection, and that row is the address translation.' },
    { id: row.id, ts: null, from: 'nat', to: 'beyond', verb: 'counted before sending', evidence: 'observed', confidence: null, source: src,
      why: `The device counted ${bytes(row.orig_bytes)} from this connection before sending it. A send that failed is counted the same, so this does not say that it left. It does not report which way out was used.` },
    back
      ? { id: row.id, ts: null, from: 'beyond', to: dst, verb: 'reached', evidence: 'inferred', confidence: null, source: 'This page',
          why: `Something came back on this connection, so the traffic probably reached this address. If the same ${key} of the device ${ping ? 'is used for' : 'talks to'} several places, the answer can be from another of them. The way there was not seen.` }
      : { id: row.id, ts: null, from: 'beyond', to: dst, verb: 'not seen', evidence: 'unknown', confidence: null, source: 'No record',
          why: 'Nothing has come back on this connection and nothing past this gateway is visible.' },
  ];
  if (back) events.push({ id: row.id, ts: null, from: 'beyond', to: 'gw', verb: 'answered', evidence: 'observed', confidence: null, source: src,
    why: `The device counted ${bytes(row.resp_bytes)} coming back. It does not report which address sent it, or whether it was a refusal.` });
  return { nodes, events };
}

/** A drop at a limit (ADR 0023): a rate or the device's own resources. A SYN flood ends here too, so it is not called "no attack". */
const isLimit = (d: DetectionRow, cls?: string) => cls === 'ratelimit_enforced' || d.category === 'resource_shed';
/** Same addresses and port, and the connection was there when the detection was made (2 s for rounding). Detections outlive a restart. */
/**
 * What a detection says of the frame that raised it (K2 of the kernel request). Read in events.rs (`push_hit`), packet.rs
 * (`classify_tiers_n`) and nat.rs on 2026-12-31: the protocol is that of the frame, and the source port is written only when the
 * record's source is the frame's sender and the ports could be read. A missing key is not said, and a record listed again after a
 * restart has neither. A row of the connection table is one for each port of a device, and shows the first place that port sent to.
 * `ports`: the row of that port can be found. `protocol`: a protocol without ports. `none`: TCP or UDP and no port, so the page
 * cannot tell which connection it was. `unsaid`: the record names no protocol, and the join is by address and port as before.
 */
export type FrameJoin = 'ports' | 'protocol' | 'none' | 'unsaid';
export const frameOf = (d: Pick<DetectionRow, 'proto' | 'src_port'>): { proto: string; port: number; join: FrameJoin } => {
  const proto = typeof d.proto === 'string' ? d.proto : '', l4 = proto === 'tcp' || proto === 'udp';
  const port = l4 && typeof d.src_port === 'number' && d.src_port > 0 ? d.src_port : 0;
  return { proto, port, join: !proto ? 'unsaid' : !l4 ? 'protocol' : port ? 'ports' : 'none' };
};
/** The row of the port that the detection's frame came from, whatever destination the row shows. */
const samePort = (d: DetectionRow, r: FlowRow) => { const k = frameOf(d); return k.join === 'ports' && d.src_ip === r.src_ip && r.proto === k.proto && r.src_port === k.port && r.ts <= d.ts + 2; };
const sameTraffic = (d: DetectionRow, r: FlowRow) => {
  const k = frameOf(d);
  return !!d.src_ip && d.src_ip === r.src_ip && d.dst_ip === r.dst_ip && d.dst_port === r.dst_port && r.ts <= d.ts + 2
    && k.join !== 'none' && (k.join === 'unsaid' || (r.proto === k.proto && (k.join !== 'ports' || r.src_port === k.port)));
};
const JOIN_WHAT: Record<Exclude<FrameJoin, 'none' | 'unsaid'>, (proto: string) => string> = {
  ports: () => 'A connection with the same protocol, addresses and ports',
  protocol: (proto) => (proto === 'icmp' ? 'A ping from the same device to the same address' : 'A connection of the same protocol from the same device to the same address'),
};
/** How two records are alike, in words. A ping, and a rule that names no port, have 0 there: no port is then claimed. */
const sameWords = (who: 'device' | 'source' | 'address', port: number) => (port ? `Same ${who}, destination and port.` : `Same ${who} and destination.`);
/** Two detections of the same source, destination and port. */
const sameTarget = (a: DetectionRow, b: DetectionRow) => !!a.src_ip && !!a.dst_ip && a.src_ip === b.src_ip && a.dst_ip === b.dst_ip && a.dst_port === b.dst_port;
/** Who a detection is about. An IPv6-only device has a hardware address and no address to show. */
const macOf = (d: DetectionRow) => d.src_device;
/** Some detections are about the network or the device itself and name no source: there is no traffic to follow. */
export const namesSource = (d: DetectionRow): boolean => !!(d.src_ip || macOf(d));
const whoOf = (d: DetectionRow, f: Pick<LiveFacts, 'devices'>) => (macOf(d) ? `Device ${macOf(d)}` : deviceName(d.src_ip, f, d.ts));

/** A live connection (`GET /api/flows` row). `goneAt`: when the device last listed it, once it no longer does. */
export function docFromFlow(row: FlowRow, f: LiveFacts, goneAt?: number): PathDoc {
  const from = `ip:${row.src_ip}`;
  const out = outside(row, f, 'checks', null);
  const checks: PathNode = { id: 'checks', kind: 'check', title: 'Checks at the start', group: 'gateway', facts: [['Decision record', NOT_REPORTED], ['Refused later', 'A connection row does not show it']] };
  return {
    format: 'hookprobe.path/1', id: row.id, mode: 'live', title: `${deviceName(row.src_ip, f, row.ts)} to ${place(row.dst_ip, row.dst_port)}`,
    proto: row.proto, source: place(row.src_ip, row.src_port), destination: place(row.dst_ip, row.dst_port),
    nodes: [sourceNode(row.src_ip, f, row.ts), gatewayNode(f), checks, ...out.nodes],
    events: [
      { id: row.id, ts: row.ts, from, to: 'gw', verb: 'sent to', evidence: 'observed', confidence: null, source: 'Connection table',
        why: 'The device holds a connection row that starts at this address.' },
      { id: row.id, ts: null, from: 'gw', to: 'checks', verb: 'let through at first', evidence: 'inferred', confidence: null, source: 'This page',
        why: 'The device makes a connection row only after its checks let the first packet through. It can refuse the connection later, for example a site by its name or a device put on hold, and the row does not show that. It does not report the decision itself.' },
      ...out.events,
    ],
    related: f.detections.filter((d) => sameTraffic(d, row)).slice(0, 8).map((d) => ({
      id: d.id, label: parseRuleMsg(d.rule_msg).text, ts: d.ts, evidence: 'inferred', why: `${sameWords('device', row.dst_port)} The device does not link the two.`,
    })),
    incidentId: incidentOf(row.src_ip, f),
    lastSeenText: goneAt !== undefined ? listed(goneAt) : row.conn_state === 'active' ? 'Active in the last 30 s' : 'Quiet for more than 30 s',
    note: `The device reports when a connection started, not when each step happened.${row.dst_port === 53 ? ' For a lookup it sent on itself, it lists its own resolver, not the server the device asked.' : ''}`,
  };
}

/** A detection (`GET /api/detections` row), joined to a connection only when address and port agree. */
export function docFromDetection(d: DetectionRow, f: LiveFacts): PathDoc {
  const r = parseRuleMsg(d.rule_msg);
  const drop = r.verdict === 'DROP', passed = r.verdict === 'PASS';
  const limited = isLimit(d, r.cls);
  const rule = `rule:${d.rule_id}`;
  const mac = macOf(d);
  const about = namesSource(d);
  const frame = frameOf(d);
  const src: PathNode = mac ? { id: 'src', kind: 'device', title: whoOf(d, f), sub: 'IPv6 only', facts: [['Hardware address', mac], ['Address', NOT_REPORTED]], graphId: d.src_ip ? `ip:${d.src_ip}` : undefined }
    : about ? sourceNode(d.src_ip, f, d.ts)
      : { id: 'src', kind: 'gap', title: 'No address given', facts: [['Why it is empty', 'This detection names no address. It can be about the device itself and not about traffic.']] };
  const target = place(d.dst_ip, d.dst_port);
  const nodes: PathNode[] = [src, gatewayNode(f), {
    id: rule, kind: 'check', title: r.text || `Rule ${d.rule_id}`, sub: `Rule ${d.rule_id}`, group: 'gateway',
    stop: drop ? (limited ? 'dropped' : 'blocked') : undefined, severity: severityOf(d.severity),
    graphId: about ? rule : undefined,
    facts: [['Decision', r.verdict ? CLASS_TEXT[r.cls ?? 'unknown'] ?? CLASS_TEXT.unknown : NOT_REPORTED], ['Rule', String(d.rule_id)], ['Severity', SEVERITY_TEXT[severityOf(d.severity)]],
      ['Heading for', target], ...(frame.proto ? [['Protocol', frame.proto] as [string, string]] : []), ...(frame.port ? [['Source port', String(frame.port)] as [string, string]] : []), ['Rule confidence', `${Math.round(d.confidence <= 1 ? d.confidence * 100 : d.confidence)}%`]],
  }];
  const seen = { id: d.id, ts: d.ts, evidence: 'observed' as const, confidence: null, source: 'Detection record' };
  const events: PathEvent[] = [
    about ? { ...seen, from: src.id, to: 'gw', verb: 'sent to', why: 'The device recorded a detection for traffic from this address.' }
      : { ...seen, ts: null, from: src.id, to: 'gw', verb: 'not seen', evidence: 'unknown', source: 'No record', why: 'The detection does not say where it came from.' },
    { ...seen, from: 'gw', to: rule, verb: drop ? (limited ? 'over the limit' : 'stopped by') : about ? 'matched' : 'recorded',
      why: !about && !drop ? 'The device recorded this rule. The record names no traffic.' : drop ? 'The device recorded that this rule matched and that the traffic was not passed on.'
        : passed ? 'The device recorded that this rule matched and that the traffic was let through.' : 'The device recorded that this rule matched. The record does not say whether the traffic was let through.' },
  ];
  const doc: PathDoc = {
    format: 'hookprobe.path/1', id: d.id, mode: 'live', title: r.text || `Rule ${d.rule_id}`, proto: frame.proto || 'Not reported',
    source: mac || (frame.port ? place(d.src_ip, frame.port) : sourceText(d.src_ip)) || NOT_REPORTED,
    destination: target, nodes, events, incidentId: incidentOf(d.src_ip, f),
    // Two detections of one address are one source's only when the lease that the address has now covers both.
    related: f.detections.filter((x) => x.id !== d.id && sameTarget(d, x)).slice(0, 8).map((x) => {
      const one = oneHolder(f.devices, d.src_ip, d.ts, x.ts);
      return { id: x.id, label: parseRuleMsg(x.rule_msg).text, ts: x.ts, evidence: 'inferred',
        why: `${sameWords(one ? 'source' : 'address', d.dst_port)}${one ? '' : ` ${NEW_LEASE_BETWEEN}`} The device does not link the two.` };
    }),
  };
  if (drop) {
    doc.note = `The traffic was heading for ${target}. It was not passed on, so nothing is drawn after the decision.`;
    return doc;
  }
  if (!about) {
    doc.note = 'This detection names no address, so there is no traffic to follow.';
    return doc;
  }
  // A connection that has ended since is still the best match, if it was listed when the detection was made.
  const listedNow = passed ? f.flows.filter((x) => sameTraffic(d, x)) : [];
  const hits = listedNow.length || !passed ? listedNow : (f.past ?? []).filter((k) => sameTraffic(d, k.row) && k.listedAt + 10 >= d.ts).map((k) => k.row);
  if (hits.length) {
    const row = hits.reduce((a, b) => (Math.abs(b.ts - d.ts) < Math.abs(a.ts - d.ts) ? b : a));
    const out = outside(row, f, rule, null);
    out.events[0] = { ...out.events[0], verb: 'probably', evidence: 'inferred', source: 'This page',
      why: `${frame.join === 'ports' || frame.join === 'protocol' ? JOIN_WHAT[frame.join](frame.proto) : `A connection from the same device to the same address${d.dst_port ? ' and port' : ''}`} ${listedNow.length ? 'is in the connection table' : 'was in the connection table while this page was open, and has ended'}${hits.length > 1 ? ` (${hits.length} match; the closest in time is shown)` : ''}. The device does not say that it is the same traffic.` };
    // Rule 1: all that follows hangs on the join, so nothing after it is called observed.
    out.events = out.events.map((e, i) => (i && seenClass(e.evidence) ? { ...e, evidence: 'inferred', source: 'This page', why: `If it is the same connection: ${e.why}` } : e));
    nodes.push(...out.nodes);
    events.push(...out.events);
    if (!frame.proto) doc.proto = `${row.proto}, if it is the same connection`;
    doc.related!.unshift({ id: row.id, label: `Connection to ${place(row.dst_ip, row.dst_port)}`, ts: row.ts, evidence: 'inferred',
      why: `${frame.join === 'ports' ? 'Same device, protocol, ports and destination.' : sameWords('device', row.dst_port)} The device does not link the two.` });
  } else {
    nodes.push({ id: 'after', kind: 'gap', title: 'What happened next', facts: [['Heading for', target]] });
    events.push({ id: d.id, ts: null, from: rule, to: 'after', verb: 'not seen', evidence: 'unknown', confidence: null, source: 'No record',
      why: !passed ? 'The detection does not say whether the traffic was let through.'
        : `The detection says the traffic was let through. ${frame.join === 'none' ? 'It names the protocol and no source port, so the page cannot tell which connection it was.'
          : f.flows.some((x) => samePort(d, x)) ? 'The connection table has a row for the same port of the device, with another destination: a row is one for each port of a device and shows the first place that port sent to.'
            : 'No connection in the table matches it now.'}` });
  }
  return doc;
}

/**
 * A connection refused to a private network upstream (A-01; a row of `blocked` in `GET /api/lan-access`). `at`: when the list was read.
 *
 * Read in `apcore.rs`, `lanaccess.rs` and `hal/src/lanaccess.rs` on 2026-12-31: unless an exception covers it, the device drops a
 * packet of one of its devices to a private network upstream and answers the sender at once. It keeps one row for each device,
 * destination, port and protocol, with the number of packets and the first and the last time: at most 32 rows, in memory. A full
 * list gives up the row tried longest ago, an exception takes away the rows it covers, and a restart empties the list. No record
 * says that the answer to the sender was sent, so no way back is drawn.
 */
export function docFromRefusal(b: Refusal, f: LiveFacts, at: number): PathDoc {
  const ip = b.src ?? '';
  const id = refusalId(b);
  const target = place(b.dst, portOf(b));
  const dev = deviceOf(b.device, ip, f);
  const who = refusedWho(b, dev);
  const last = at - b.last_seen_s_ago;
  const first = b.first_seen_s_ago === undefined ? null : at - b.first_seen_s_ago;
  const base = sourceNode(ip, f);
  /** The address of the last refused packet is not this device's any more: it has another one, or another device has this one. */
  const there = f.devices.find((x) => x.ip === ip);
  const moved = !!(dev?.ip && dev.ip !== ip) || !!(there?.mac && there.mac.toLowerCase() !== b.device.toLowerCase());
  // The evidence graph knows a device by an IPv4 address; anything else is not looked up there.
  const src: PathNode = { ...base, id: 'src', kind: 'device', title: who, sub: ip || 'Address not reported', graphId: /^\d+(\.\d+){3}$/.test(ip) ? base.graphId : undefined,
    facts: [['Address at the last try', ip || NOT_REPORTED], ...(dev?.ip && dev.ip !== ip ? [['Address now', dev.ip] as [string, string]] : []), ['Hardware address', b.device], ...nameFact(dev)] };
  const nodes: PathNode[] = [src, gatewayNode(f), {
    id: 'refusal', kind: 'check', title: 'Private network upstream', sub: 'Refused', group: 'gateway', stop: 'blocked',
    facts: [['Decision', 'Refused. Private networks upstream are closed, and only the owner or a signed policy opens them.'], ['Heading for', target],
      ['Protocol', b.proto === 'other' ? 'Another protocol than TCP, UDP or ping' : b.proto], ['Refused', `${packets(b.count)}. The device counts packets, not connections.`],
      ['First tried', first === null ? NOT_REPORTED : stamp(first)], ['Last tried', stamp(last)],
      ['What the sender gets', 'A refusal at once, by design. No record says that it was sent.'],
      ['This list', 'At most 32 rows, kept in memory. A full list gives up the row tried longest ago, an exception takes away the rows it covers, and a restart empties it.']],
  }];
  // The row has two times of its own: the first packet and the last. The way in carries the first, the decision the last.
  const seen = { id, evidence: 'observed' as const, confidence: null, source: 'Refused connections' };
  return {
    format: 'hookprobe.path/1', id, mode: 'live', title: `${who} to ${target}: refused`, proto: b.proto === 'other' ? 'Not TCP, UDP or ping' : b.proto,
    source: ip || b.device, destination: target, nodes,
    events: [
      { ...seen, ts: first ?? last, from: 'src', to: 'gw', verb: 'sent to', why: `The device recorded packets of this device that it refused. The time is that of the ${first === null ? 'last' : 'first'} one.` },
      { ...seen, ts: last, from: 'gw', to: 'refusal', verb: 'refused by', why: `The device recorded that it refused ${packets(b.count)} of this device to ${target} and did not pass ${b.count === 1 ? 'it' : 'them'} on. The time is that of the last one.` },
    ],
    // A detection carries the address only. It is this device's when the device still has that address, under a lease that
    // is not newer than the detection.
    related: ip ? f.detections.filter((d) => d.src_ip === ip && d.dst_ip === b.dst).slice(0, 8).map((d) => ({
      id: d.id, label: parseRuleMsg(d.rule_msg).text, ts: d.ts, evidence: 'inferred' as const,
      why: `${moved ? `Same address and destination. ${ADDRESS_MOVED}` : holderAt(f.devices, ip, d.ts).earlier ? `Same address and destination. ${NEW_LEASE_BETWEEN}` : 'Same device and destination.'} The device does not link the two.`,
    })) : [],
    incidentId: ip ? incidentOf(ip, f) : null,
    lastSeenText: `Last tried ${stamp(last)}`,
    note: `The traffic was heading for ${target}. It was not passed on, so nothing is drawn after the decision.`,
  };
}

/** What names a detection. Its number alone does not: the device gives the numbers out again after a restart. */
export type Known = Pick<DetectionRow, 'ts'> & Partial<Pick<DetectionRow, 'rule_id' | 'src_ip' | 'dst_ip' | 'dst_port'>>;
/** Before this (2020) the device had not set its clock yet and counts from 1970. */
const CLOCK_SET = 1_577_836_800;
/** The most a time already recorded can move while the device runs (MAX_RESYNC_STEP_MS in mcstate.rs), in seconds. */
const RESYNC_S = 3600;

/**
 * The detection a trace is about. `known`: what was seen of it before, or only its time (from a saved link). Under the same
 * number it must be the same record; if it is not, the same record is looked for under another number.
 */
export function findDetection(list: DetectionRow[], id: string, known?: Known): DetectionRow | undefined {
  const own = list.find((d) => d.id === id);
  if (!known) return own;
  const full = known.rule_id !== undefined;
  const alike = (d: DetectionRow) => !full || (d.rule_id === known.rule_id && d.src_ip === known.src_ip && d.dst_ip === known.dst_ip && d.dst_port === known.dst_port);
  const off = (d: DetectionRow) => Math.abs(d.ts - known.ts);
  if (own && alike(own) && (off(own) <= (full ? RESYNC_S : 2) || known.ts < CLOCK_SET)) return own;
  const again = list.filter((d) => alike(d) && off(d) < 1);
  return again.length === 1 ? again[0] : undefined;
}

// ── Live rows, kept while the page is open ───────────────────────────────────────────────────────

/** A connection this page has seen. `gone`: the device no longer lists it, so what is shown is history. */
export interface KeptFlow { row: FlowRow; listedAt: number; gone: boolean }
export const KEEP_FLOWS = 256;

/**
 * Take in one answer of `/api/flows`. A row whose counters went backwards comes from an answer that was overtaken
 * by a newer one, and is ignored. Rows no longer listed are kept, marked `gone`, newest first, up to the cap.
 */
export function keepFlows(prev: ReadonlyMap<string, KeptFlow>, rows: FlowRow[], now: number, cap = KEEP_FLOWS): Map<string, KeptFlow> {
  const out = new Map<string, KeptFlow>();
  for (const row of rows) {
    if (!row?.id || out.has(row.id)) continue;
    const old = prev.get(row.id);
    const older = old && (row.orig_bytes < old.row.orig_bytes || row.resp_bytes < old.row.resp_bytes);
    out.set(row.id, { row: older ? old.row : row, listedAt: now, gone: false });
  }
  for (const k of [...prev.values()].filter((x) => !out.has(x.row.id)).sort((a, b) => b.listedAt - a.listedAt)) {
    if (out.size >= cap) break;
    out.set(k.row.id, { ...k, gone: true });
  }
  return out;
}

export interface PickRow { id: string; kind: 'Connection' | 'Detection' | 'Refusal'; ts: number; from: string; fromIp: string; to: string; proto: string; result: string; gone: boolean;
  /** The address the device has now, when the record names the device by its hardware address and the list knows it. */
  fromNow?: string }
export interface PickFilter { device?: string; destination?: string; proto?: string; windowS?: number; text?: string; only?: ReadonlySet<string> }

/** What can be followed right now, newest first. */
export function pickRows(f: LiveFacts, kept: ReadonlyMap<string, KeptFlow>, q: PickFilter, now: number): PickRow[] {
  const rows: PickRow[] = [
    ...[...kept.values()].map(({ row, gone }): PickRow => ({ id: row.id, kind: 'Connection', ts: row.ts, from: deviceName(row.src_ip, f, row.ts), fromIp: row.src_ip,
      to: place(row.dst_ip, row.dst_port), proto: row.proto, result: row.resp_bytes > 0 ? 'Answered' : 'No answer seen', gone })),
    ...f.detections.filter(namesSource).map((d): PickRow => { const r = parseRuleMsg(d.rule_msg); return { id: d.id, kind: 'Detection', ts: d.ts, from: whoOf(d, f), fromIp: d.src_ip,
      to: place(d.dst_ip, d.dst_port), proto: frameOf(d).proto, result: `${r.verdict === 'DROP' ? (isLimit(d, r.cls) ? 'Dropped' : 'Blocked') : r.verdict ? 'Let through' : 'Decision not reported'}: ${r.text}`, gone: false }; }),
    // Its time is that of the last refused packet, counted back from the reading of the list.
    ...(f.refused?.list ?? []).map((b): PickRow => { const dev = deviceOf(b.device, b.src ?? '', f); return { id: refusalId(b), kind: 'Refusal', ts: f.refused!.at - b.last_seen_s_ago, from: refusedWho(b, dev), fromIp: b.src ?? '', fromNow: dev?.ip,
      to: place(b.dst, portOf(b)), proto: b.proto === 'other' ? '' : b.proto, result: `Blocked: private network upstream, ${packets(b.count)}`, gone: false }; }),
  ];
  const text = (q.text ?? '').trim().toLowerCase();
  return rows.filter((r) => (!q.device || (r.fromNow ?? r.fromIp) === q.device)
    && (!q.destination || r.to === q.destination || r.to.startsWith(`${q.destination}:`))
    && (!q.proto || r.proto === q.proto)
    && (!q.windowS || r.ts >= now - q.windowS)
    && (!q.only || q.only.has(r.id))
    && (!text || `${r.from} ${r.fromIp} ${r.to} ${r.result}`.toLowerCase().includes(text)))
    .sort((a, b) => b.ts - a.ts);
}

/**
 * "19:02:11", with milliseconds when the record has them, and with the date when it is another day than `day` (today).
 * A time from before the device set its clock says so.
 */
export function stamp(ts: number, day = Date.now() / 1000): string {
  const d = new Date(ts * 1000), ref = new Date(day * 1000);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  const ms = Math.min(999, Math.round((ts - Math.floor(ts)) * 1000));
  const time = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}${ms ? `.${p(ms, 3)}` : ''}`;
  if (ts < CLOCK_SET) return `${time}, clock not set`;
  if (d.toDateString() === ref.toDateString()) return time;
  return `${d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: d.getFullYear() === ref.getFullYear() ? undefined : 'numeric' })} ${time}`;
}
