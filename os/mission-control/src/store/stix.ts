// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * stix — incidents and detections as a STIX 2.1 bundle, for handing them to somebody else (docs/design/stix-export.md).
 * ADR 0089 D1: the device keeps its own format; STIX is an export format only.
 *
 * What a record becomes:
 *   the exporting device  -> `identity` (class "system"), the maker of every object
 *   a detection, seen     -> `observed-data` -> `network-traffic` -> `ipv4-addr` / `ipv6-addr`
 *   a detection, its rule -> an external reference and labels on that `observed-data`
 *   a MITRE technique     -> `attack-pattern` + `sighting` (this device saw it once, with the observed data as evidence)
 *   an incident           -> `incident` + one `relationship` ("related-to") per detection of it in the file
 *
 * What is never written: a record without a real time (STIX needs a UTC time), a stand-in number for an IPv6 source
 * (store/sourceName.ts), the name or hardware address of a device, and anything the page concluded by itself.
 * No Solid, no fetch: the same in the browser and in Node's unit tests.
 */
import type { DetectionRow, IncidentRow } from './api';
import { countInTitle } from './deviceNames.ts';
import { sourceText, standIn } from './sourceName.ts';

/** SHA-1 (FIPS 180-4), for UUID version 5 only. WebCrypto is absent on plain HTTP, and this must be the same in Node. */
export function sha1(msg: Uint8Array): Uint8Array {
  const len = msg.length, blocks = ((len + 8) >> 6) + 1, w = new Uint32Array(80), m = new Uint8Array(blocks * 64);
  m.set(msg); m[len] = 0x80;
  const view = new DataView(m.buffer);
  view.setUint32(m.length - 8, Math.floor(len / 0x20000000)); view.setUint32(m.length - 4, (len << 3) >>> 0);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  for (let b = 0; b < m.length; b += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(b + i * 4);
    for (let i = 16; i < 80; i++) { const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = (x << 1) | (x >>> 31); }
    let a = h0, bb = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      const f = i < 20 ? (bb & c) | (~bb & d) : i < 40 ? bb ^ c ^ d : i < 60 ? (bb & c) | (bb & d) | (c & d) : bb ^ c ^ d;
      const k = i < 20 ? 0x5a827999 : i < 40 ? 0x6ed9eba1 : i < 60 ? 0x8f1bbcdc : 0xca62c1d6;
      const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0;
      e = d; d = c; c = (bb << 30) | (bb >>> 2); bb = a; a = t;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + bb) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
  }
  const out = new Uint8Array(20), o = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((h, i) => o.setUint32(i * 4, h >>> 0));
  return out;
}

const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const dashed = (h: string) => `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;

/** UUID version 5 (RFC 4122): the same namespace and name give the same id, on every device. */
export function uuid5(namespace: string, name: string): string {
  const ns = Uint8Array.from(namespace.replace(/-/g, '').match(/../g) ?? [], (x) => parseInt(x, 16));
  const text = new TextEncoder().encode(name), all = new Uint8Array(16 + text.length);
  all.set(ns); all.set(text, 16);
  const h = sha1(all).slice(0, 16);
  h[6] = (h[6] & 0x0f) | 0x50; h[8] = (h[8] & 0x3f) | 0x80;
  return dashed(hex(h));
}

/** UUID version 4 from 16 random bytes. */
export function uuid4(random: Uint8Array): string {
  const h = random.slice(0, 16);
  h[6] = (h[6] & 0x0f) | 0x40; h[8] = (h[8] & 0x3f) | 0x80;
  return dashed(hex(h));
}

/** The namespace the standard gives for the ids of addresses and traffic (STIX 2.1, section 2.9). */
const OBSERVABLE_NS = '00abedb4-aa42-466c-9c01-fed23315a9b7';
/** The id of an observable: its id-contributing properties as JSON with sorted keys, hashed. Two files name one address alike. */
const observableId = (type: string, props: Record<string, unknown>): string =>
  `${type}--${uuid5(OBSERVABLE_NS, JSON.stringify(Object.fromEntries(Object.keys(props).sort().map((k) => [k, props[k]]))))}`;

export type StixObject = { type: string; id: string } & Record<string, unknown>;
export interface StixBundle { type: 'bundle'; id: string; objects: StixObject[] }
export interface StixCounts {
  incidents: number; detections: number;
  /** Left out: recorded before the device's clock was set. */
  noTime: number;
  /** Left out: a detection that names no address at all (a radio event, a frame without a source). */
  noAddress: number;
}
export interface StixInput {
  incidents: readonly IncidentRow[];
  detections: readonly DetectionRow[];
  /** Seconds, the time of the export. */
  now: number;
  /** Whether a time was recorded before the device's clock was set (`isUnsynced`, store/story.ts). */
  unsynced: (ts: number) => boolean;
  /** `n` random bytes (`crypto.getRandomValues`). */
  random: (n: number) => Uint8Array;
  /** The name of a MITRE technique, or its id when the page does not know it (`mitreName`, store/api.ts). */
  techniqueName: (id: string) => string;
}

const SEVERITY = ['', 'critical', 'high', 'medium', 'low', 'info'];
const TECHNIQUE = /^T\d{4}(\.\d{3})?$/;
const LAYER4 = new Set(['tcp', 'udp', 'icmp']);
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const GROUPS = /^[0-9a-f]{1,4}(:[0-9a-f]{1,4})*$/;
/** An IPv6 address in groups of hex digits with at most one "::", in lower case; '' when the text is not one, or is "::". */
function ipv6(text: string): string {
  const value = text.toLowerCase(), sides = value.split('::');
  if (sides.length > 2 || !sides.every((side) => side === '' || GROUPS.test(side))) return '';
  const groups = sides.reduce((n, side) => n + (side ? side.split(':').length : 0), 0);
  return (sides.length === 2 ? groups > 0 && groups <= 7 : groups === 8) ? value : '';
}
/**
 * The address as it may be written, or '': the address of one host, not 0.0.0.0, and for a source not a number that stands
 * for an IPv6 one. The device writes addresses only. A text that is none is not written, so that no file holds an object
 * which the standard refuses.
 */
const written = (ip: string | undefined, source: boolean): string =>
  !ip || ip === '0.0.0.0' || (source && standIn(ip)) ? '' : IPV4.test(ip) ? ip : ipv6(ip);
const port = (p: unknown): p is number => Number.isInteger(p) && (p as number) > 0 && (p as number) <= 65535;
/** The last second that a date with a year of four digits can hold; STIX has no other. */
const LAST = 253402300799;

export function stixBundle(input: StixInput): { bundle: StixBundle; counts: StixCounts } {
  const iso = (ts: number) => new Date(ts * 1000).toISOString();
  const fresh = (type: string) => `${type}--${uuid4(input.random(16))}`;
  const now = iso(input.now);
  const counts: StixCounts = { incidents: 0, detections: 0, noTime: 0, noAddress: 0 };
  const timed = (ts: number) => Number.isFinite(ts) && !input.unsynced(ts) && ts <= LAST;

  const maker: StixObject = { type: 'identity', spec_version: '2.1', id: fresh('identity'), created: now, modified: now, name: 'HookProbe OS device', identity_class: 'system' };
  const by = { created_by_ref: maker.id };
  const observables = new Map<string, StixObject>(), techniques = new Map<string, StixObject>();
  const observed: StixObject[] = [], sightings: StixObject[] = [], incidents: StixObject[] = [], links: StixObject[] = [];
  /** The observed data of each detection in the file, by its source as the device keys it. The key itself is not written. */
  const from = new Map<string, string[]>();

  const address = (value: string): StixObject => {
    const type = value.includes(':') ? 'ipv6-addr' : 'ipv4-addr', o = { type, spec_version: '2.1', id: observableId(type, { value }), value };
    observables.set(o.id, o);
    return o;
  };

  for (const d of input.detections) {
    if (!timed(d.ts)) { counts.noTime++; continue; }
    const source = written(d.src_ip, true), target = written(d.dst_ip, false);
    const src = source ? address(source) : null, dst = target ? address(target) : null;
    if (!src && !dst) { counts.noAddress++; continue; }
    const family = (src ?? dst)!.type === 'ipv6-addr' ? 'ipv6' : 'ipv4';
    const traffic: Record<string, unknown> = { protocols: d.proto && LAYER4.has(d.proto) ? [family, d.proto] : [family] };
    if (src) traffic.src_ref = src.id;
    if (dst) traffic.dst_ref = dst.id;
    if (port(d.src_port)) traffic.src_port = d.src_port;
    if (port(d.dst_port)) traffic.dst_port = d.dst_port;
    const flow: StixObject = { type: 'network-traffic', spec_version: '2.1', id: observableId('network-traffic', traffic), ...traffic };
    observables.set(flow.id, flow);

    const at = iso(d.ts), sure = Number.isFinite(d.confidence) ? { confidence: Math.max(0, Math.min(100, Math.round(d.confidence * 100))) } : {};
    const rule = { source_name: 'HookProbe OS rule', external_id: String(d.rule_id), ...(d.rule_msg ? { description: d.rule_msg } : {}) };
    const labels = [d.category, SEVERITY[d.severity] && `severity-${SEVERITY[d.severity]}`].filter((x): x is string => !!x);
    const seen: StixObject = {
      type: 'observed-data', spec_version: '2.1', id: fresh('observed-data'), ...by, created: at, modified: at,
      first_observed: at, last_observed: at, number_observed: 1,
      object_refs: [flow.id, ...(src ? [src.id] : []), ...(dst ? [dst.id] : [])],
      ...(labels.length ? { labels } : {}), ...sure,
      external_references: [rule, ...(d.id ? [{ source_name: 'HookProbe OS record', external_id: d.id }] : [])],
    };
    observed.push(seen);
    counts.detections++;
    if (d.src_ip) from.set(d.src_ip, [...(from.get(d.src_ip) ?? []), seen.id]);

    if (TECHNIQUE.test(d.mitre)) {
      let technique = techniques.get(d.mitre);
      if (!technique) {
        technique = {
          type: 'attack-pattern', spec_version: '2.1', id: fresh('attack-pattern'), ...by, created: now, modified: now, name: input.techniqueName(d.mitre),
          external_references: [{ source_name: 'mitre-attack', external_id: d.mitre, url: `https://attack.mitre.org/techniques/${d.mitre.replace('.', '/')}/` }],
        };
        techniques.set(d.mitre, technique);
      }
      sightings.push({
        type: 'sighting', spec_version: '2.1', id: fresh('sighting'), ...by, created: at, modified: at, ...(d.rule_msg ? { description: d.rule_msg } : {}),
        first_seen: at, last_seen: at, count: 1, ...sure,
        sighting_of_ref: technique.id, observed_data_refs: [seen.id], where_sighted_refs: [maker.id],
      });
    }
  }

  for (const i of input.incidents) {
    if (!timed(i.ts)) { counts.noTime++; continue; }
    const at = iso(i.ts), mine = from.get(i.device_ip) ?? [], counted = countInTitle(i.title);
    const state = [i.priority && `${i.priority} priority`, i.status].filter(Boolean).join(', ');
    const held = Number.isFinite(counted)
      ? `The device counts ${counted} detection${counted === 1 ? '' : 's'}; ${mine.length} ${mine.length === 1 ? 'is' : 'are'} in this file.`
      : `${mine.length} of its detections ${mine.length === 1 ? 'is' : 'are'} in this file.`;
    const incident: StixObject = {
      // The device writes its own number for an IPv6 source into the title as if it were an address. Here it is said in words.
      type: 'incident', spec_version: '2.1', id: fresh('incident'), ...by, created: at, modified: at,
      name: standIn(i.device_ip) ? i.title.split(i.device_ip).join(sourceText(i.device_ip)) : i.title,
      description: state ? `${state[0].toUpperCase()}${state.slice(1)}. ${held}` : held,
    };
    incidents.push(incident);
    counts.incidents++;
    for (const target of mine) {
      links.push({ type: 'relationship', spec_version: '2.1', id: fresh('relationship'), ...by, created: at, modified: at, relationship_type: 'related-to', source_ref: incident.id, target_ref: target });
    }
  }

  return { bundle: { type: 'bundle', id: fresh('bundle'), objects: [maker, ...observables.values(), ...observed, ...techniques.values(), ...sightings, ...incidents, ...links] }, counts };
}
