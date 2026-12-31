// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet": the rules of store/journey.ts, the layout and the demo journeys. docs/design/follow-the-packet.md 3.3.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { advance, buildJourney, carry, deviceName, docFromDetection, docFromFlow, docFromRefusal, findDetection, fold, follow, frameOf, isInside, keepFlows, linkedEarlier, linkedName, membersOf, moved, parseRefusals, passes, pickRows, refusalId, seenAt, stamp, start, wayOf, type LiveFacts, type PathDoc, type PathEvent, type Play } from '../../src/store/journey.ts';
import { layout } from '../../src/store/journeyLayout.ts';
import { EARLIER_HOLDER, NAME_BASIS, NEW_LEASE_BETWEEN, holderAt, named, oneHolder } from '../../src/store/deviceNames.ts';
import { sourceText, standIn } from '../../src/store/sourceName.ts';
import { demos } from '../../src/store/journeyDemo.ts';
import { ANSWER_MAX, WALK, beginWalk, openable, takeAnswer, tooFar, type Answer, type Walk } from '../../src/store/graphWalk.ts';

const T = 1_798_500_000;
const flow = (o = {}) => ({ id: 'flow:heqk:3:77', ts: T, src_ip: '10.99.0.7', src_port: 51000, dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp', conn_state: 'active', orig_bytes: 900, resp_bytes: 5000, ...o });
const det = (o = {}) => ({ id: 'det:heqk:5', ts: T + 2, rule_id: 1200113, rule_msg: 'Port scan (DROP, framedrop)', category: 'port_scan', severity: 2, mitre: 'T1046', src_ip: '10.99.0.7', dst_ip: '203.0.113.9', dst_port: 443, confidence: 0.9, ...o });
const facts = (o: Partial<LiveFacts> = {}): LiveFacts => ({ devices: [{ ip: '10.99.0.7', hostname: 'laptop', label: null }], detections: [], flows: [], incidents: [], lanCidr: '10.99.0.0/24', gatewayIp: '10.99.0.1', ...o });
const evt = (o: Partial<PathEvent>): PathEvent => ({ id: 'e', ts: T, from: 'a', to: 'b', verb: 'v', evidence: 'observed', confidence: null, source: 's', why: 'w', ...o });
const doc = (events: PathEvent[], o: Partial<PathDoc> = {}): PathDoc => ({ format: 'hookprobe.path/1', id: 't', mode: 'live', title: 't', proto: 'tcp', source: 'a', destination: 'c',
  nodes: [{ id: 'a', kind: 'device', title: 'A' }, { id: 'b', kind: 'gateway', title: 'B' }, { id: 'c', kind: 'destination', title: 'C' }], events, ...o });
const demo = (key: string) => buildJourney(demos(T).find((d) => d.key === key)!.doc);

test('live connection: what the row proves is observed, what this page concludes is not', () => {
  const j = buildJourney(docFromFlow(flow(), facts()));
  const by = Object.fromEntries(j.steps.map((s) => [s.verb, s]));
  assert.equal(by['sent to'].evidence, 'observed');
  assert.equal(by['let through at first'].evidence, 'inferred');
  assert.equal(by['counted before sending'].evidence, 'observed');
  // What a connection row proves, as the kernel side read it on 2026-12-30: the first packet passed every check, and the
  // bytes are counted before the sending. It does not prove that the connection is allowed now, or that anything left.
  assert.match(by['let through at first'].why, /first packet/);
  assert.match(by['let through at first'].why, /refuse the connection later/);
  assert.match(by['counted before sending'].why, /before sending it\. A send that failed is counted the same/);
  assert.equal(j.steps.some((s) => /^(handed out|sent out|let through)$/.test(s.verb)), false, 'no step says that it left, or that it is allowed');
  // The same three facts in the kernel source, so that a change there is noticed here.
  const nat = readFileSync(new URL('../../../kernel/arch-aarch64/src/nat.rs', import.meta.url), 'utf8');
  const ap = readFileSync(new URL('../../../kernel/kernel/src/apcore.rs', import.meta.url), 'utf8');
  assert.match(nat, /fn lookup_or_alloc\(proto: u8, in_if: u8, in_mac: &\[u8; 6\], in_ip: &\[u8; 4\], in_port: u16,/, 'a row is one for each port of the device: no destination in its key');
  assert.match(nat, /e\.bytes_out \+= /, 'the bytes are counted where the frame is translated');
  const made = ap.indexOf('nat::outbound_redirect(frame, nif, &cfg.inside_net, Some('), sent = ap.indexOf('nic.wan_tx(&nbuf[..k])', made), failed = ap.indexOf('c.nat_tx_fail += 1', sent);
  assert.ok(made > 0 && sent > made && failed > sent, 'translated and counted first, sent after, and a failed send is only a counter of the device');
  assert.equal(by['reached'].evidence, 'inferred');
  assert.equal(by['answered'].evidence, 'observed');
  assert.equal(j.end, 'answered');
  assert.deepEqual([j.seen, j.total], [4, 6]);
  assert.ok(j.steps.every((s) => s.evidence !== 'verified'), 'the page never says verified by itself');
});

test('live connection without an answer: the way out is unknown and delivery is not claimed', () => {
  const j = buildJourney(docFromFlow(flow({ resp_bytes: 0 }), facts()));
  assert.equal(j.end, 'sent');
  assert.equal(j.steps.find((s) => s.to === 'dest')!.evidence, 'unknown');
  assert.ok(!j.steps.some((s) => s.back));
});

test('a step without a time of its own has none', () => {
  const j = buildJourney(docFromFlow(flow(), facts()));
  assert.deepEqual(j.steps.map((s) => s.ts), [T, null, null, null, null, null]);
  assert.equal(j.lastSeen, null);
  assert.match(j.lastSeenText!, /Active/);
});

test('the way out is not claimed: tunnelled and management connections are in the same table', () => {
  const d = docFromFlow(flow(), facts({ wanIp: '192.0.2.44' }));
  const nat = d.nodes.find((n) => n.id === 'nat')!;
  assert.equal(nat.sub, undefined);
  assert.equal(Object.fromEntries(nat.facts!)['Way out (internet, tunnel or management)'], 'Not reported by this device');
  assert.match(docFromFlow(flow({ dst_port: 53, proto: 'udp' }), facts()).note!, /own resolver/);
});

test('a ping has no port: none is named, and its row is one for each ping identifier', () => {
  const ping = flow({ id: 'flow:heqk:6:88', proto: 'icmp', src_port: 0, dst_ip: '192.0.2.53', dst_port: 0 });
  const d = docFromFlow(ping, facts());
  assert.deepEqual([d.source, d.destination, d.proto], ['10.99.0.7', '192.0.2.53', 'icmp']);
  const said = JSON.stringify(d);
  assert.doesNotMatch(said, /:0"|port 0|each port|[Tt]hat port|same port|and port/, 'no port is named for a ping');
  assert.match(said, /one row for each ping identifier of the sending device, not for each address\./);
  assert.match(said, /Outside address and ping identifier/);
  assert.equal(Object.fromEntries(d.nodes.find((n) => n.id === 'dest')!.facts!).Port, 'None: a ping has no port');
  assert.match(buildJourney(d).steps.find((s) => s.verb === 'reached')!.why, /the same ping identifier of the device is used for several places/);
  // A connection with ports keeps its words, and a port that is only missing is not called a ping.
  assert.match(JSON.stringify(docFromFlow(flow(), facts())), /one row for each port of the sending device, not for each connection\./);
  assert.equal(Object.fromEntries(docFromFlow(flow({ dst_port: 0 }), facts()).nodes.find((n) => n.id === 'dest')!.facts!).Port, '—');
  // The same three facts in the kernel source, so that a change there is noticed here.
  const nat = readFileSync(new URL('../../../kernel/arch-aarch64/src/nat.rs', import.meta.url), 'utf8');
  const mc = readFileSync(new URL('../../../kernel/kernel/src/mcstate.rs', import.meta.url), 'utf8');
  assert.ok(nat.includes('in_port: u16, // TCP/UDP src port, or ICMP echo id'), 'the row of a ping is kept under its identifier');
  assert.ok(nat.includes('if e.dport == 0 && proto != 1 {'), 'the row of a ping gets no destination port');
  assert.ok(mc.includes('if f.proto == 1 { 0 } else { f.sport }'), 'the device sends 0 as the source port of a ping');
});

// A row of `blocked` as heqk writes it (`render_lan_access`, http.rs).
const refusal = (o = {}) => ({ device: '02:00:00:00:00:51', src: '10.99.0.7', dst: '192.168.1.50', dport: 631, proto: 'tcp', count: 3, first_seen_s_ago: 600, last_seen_s_ago: 20, ...o });

test('a refused connection: the journey ends at the decision, with what the device recorded and no more', () => {
  const d = docFromRefusal(refusal(), facts(), T);
  const j = buildJourney(d);
  assert.equal(j.end, 'blocked');
  assert.deepEqual(j.steps.map((s) => [s.from, s.verb, s.to, s.evidence, s.ts]), [['src', 'sent to', 'gw', 'observed', T - 600], ['gw', 'refused by', 'refusal', 'observed', T - 20]],
    'the row has two times of its own: the way in carries the first packet, the decision the last');
  assert.deepEqual([d.nodes[2].title, d.nodes[2].sub], ['Private network upstream', 'Refused']);
  assert.deepEqual(d.nodes.map((n) => n.id), ['src', 'gw', 'refusal'], 'nothing is drawn after the decision: no destination, no way back');
  assert.equal(d.nodes[2].stop, 'blocked');
  assert.deepEqual([d.id, d.source, d.destination, d.proto, d.lastSeenText], ['refused:02:00:00:00:00:51|192.168.1.50|631|tcp', '10.99.0.7', '192.168.1.50:631', 'tcp', `Last tried ${stamp(T - 20)}`]);
  assert.equal(d.title, 'laptop to 192.168.1.50:631: refused');
  const f = Object.fromEntries(d.nodes[2].facts!);
  assert.equal(f.Refused, '3 packets. The device counts packets, not connections.');
  assert.deepEqual([f['First tried'], f['Last tried']], [stamp(T - 600), stamp(T - 20)], 'the times count back from the reading of the list');
  assert.match(f['What the sender gets'], /No record says that it was sent/);
  assert.match(j.steps[1].why, /refused 3 packets of this device to 192\.168\.1\.50:631 and did not pass them on\. The time is that of the last one\./);
  assert.match(j.steps[0].why, /The time is that of the first one\./);
  assert.deepEqual(Object.fromEntries(d.nodes[0].facts!), { 'Address at the last try': '10.99.0.7', 'Hardware address': '02:00:00:00:00:51', 'Its name': NAME_BASIS.hostname },
    'a list that gives a device no hardware address is read by the address');
  assert.equal(d.nodes[0].graphId, 'ip:10.99.0.7');
  // One packet, a ping, and a row without an address or a first time.
  const one = docFromRefusal(refusal({ proto: 'icmp', dport: 0, count: 1, src: undefined, first_seen_s_ago: undefined }), facts(), T);
  assert.deepEqual([one.destination, one.source, one.title], ['192.168.1.50', '02:00:00:00:00:51', 'Device 02:00:00:00:00:51 to 192.168.1.50: refused']);
  assert.match(one.events[1].why, /refused 1 packet of this device to 192\.168\.1\.50 and did not pass it on/);
  assert.equal(Object.fromEntries(one.nodes[2].facts!)['First tried'], 'Not reported by this device');
  assert.deepEqual(one.events.map((e) => e.ts), [T - 20, T - 20], 'without a first time both steps carry the last, and the way in says so');
  assert.match(one.events[0].why, /The time is that of the last one\./);
  assert.equal(one.nodes[0].graphId, undefined);
  assert.doesNotMatch(JSON.stringify(one), /:0"|port 0/, 'no port is named for a ping');
  // An IPv6 device is not looked up in the evidence graph, which knows devices by an IPv4 address.
  assert.equal(docFromRefusal(refusal({ src: 'fd00::7', dst: 'fd12::50' }), facts(), T).nodes[0].graphId, undefined);
  // A detection of the same device and destination is related, as this page's own join.
  const rel = docFromRefusal(refusal(), facts({ detections: [det({ dst_ip: '192.168.1.50' }), det({ id: 'det:heqk:6' })] }), T).related!;
  assert.deepEqual(rel.map((r) => [r.id, r.evidence]), [['det:heqk:5', 'inferred']]);
});

test('refused connections: listed with the rest, read with care, and pinned to the kernel source', () => {
  const rows = pickRows(facts({ detections: [det()], refused: { list: [refusal(), refusal({ device: '02:00:00:00:00:52', src: '10.99.0.9', proto: 'other', dport: 0, count: 1 })], at: T + 30 } }), keepFlows(new Map(), [flow()], T), {}, T + 30);
  assert.deepEqual(rows.map((r) => r.kind), ['Refusal', 'Refusal', 'Detection', 'Connection'], 'newest first, by the last refused packet');
  const r = rows.find((x) => x.fromIp === '10.99.0.7' && x.kind === 'Refusal')!;
  assert.deepEqual([r.id, r.ts, r.from, r.to, r.proto, r.result], [refusalId(refusal()), T + 10, 'laptop', '192.168.1.50:631', 'tcp', 'Blocked: private network upstream, 3 packets']);
  assert.equal(rows[1].result.endsWith('1 packet'), true);
  assert.deepEqual(pickRows(facts({ refused: { list: [refusal()], at: T } }), new Map(), { device: '10.99.0.9' }, T), [], 'the device filter goes by the address of the device that tried');
  assert.equal(pickRows(facts({ refused: { list: [refusal()], at: T } }), new Map(), { only: new Set(['det:heqk:5']) }, T).length, 0, 'an incident lists only what the device says belongs to it');
  // What the device does not report is null, never an empty list; a row that lacks a field is left out, and text stays text.
  assert.equal(parseRefusals({ exceptions: [] }), null);
  assert.equal(parseRefusals(null), null);
  assert.deepEqual(parseRefusals({ blocked: [] }), []);
  const got = parseRefusals({ blocked: [refusal(), null, { device: 'x' }, refusal({ count: -1 }), refusal({ dst: '' }), refusal({ last_seen_s_ago: '5' }), refusal({ src: '<img src=x>', first_seen_s_ago: null })] })!;
  assert.equal(got.length, 2);
  assert.deepEqual(got[0], refusal());
  assert.deepEqual([got[1].src, got[1].first_seen_s_ago], ['<img src=x>', undefined]);
  // The facts the words above rest on, in the kernel source, so that a change there is noticed here.
  const http = readFileSync(new URL('../../../kernel/kernel/src/http.rs', import.meta.url), 'utf8');
  const hal = readFileSync(new URL('../../../kernel/hal/src/lanaccess.rs', import.meta.url), 'utf8');
  const ap = readFileSync(new URL('../../../kernel/kernel/src/apcore.rs', import.meta.url), 'utf8');
  for (const field of ['\\"device\\":', '\\"src\\":', '\\"dst\\":', '\\"dport\\":{}', '\\"proto\\":', '\\"count\\":{}', '\\"first_seen_s_ago\\":{}', '\\"last_seen_s_ago\\":{}']) assert.ok(http.includes(field), `the route writes ${field}`);
  assert.ok(http.includes('match e.proto { 6 => "tcp", 17 => "udp", 1 | 58 => "icmp", _ => "other" }'), 'the four words for a protocol');
  assert.ok(hal.includes('pub const BLOCKS_MAX: usize = 32;'), 'at most 32 rows');
  assert.ok(hal.includes('e.mac == mac && e.dst == dst && e.dport == dport && e.proto == proto'), 'one row for each device, destination, port and protocol');
  assert.ok(hal.includes('(0..BLOCKS_MAX).min_by_key(|&i| self.b[i].last_ms)'), 'a full list gives up the row tried longest ago');
  assert.ok(/lanaccess::Verdict::Refused \{[\s\S]{0,400}?act = Act::Drop;/.test(ap), 'a refused packet is dropped');
});

test('a device has one name on every page, and the trace page says what the name rests on', () => {
  // The first of five that the row has, always in the same order.
  assert.deepEqual(named({ label: 'Office printer', mdns_name: 'HP LaserJet', hostname: 'NPI1234', mdns_model: 'M404', model: 'Printer' }), { name: 'Office printer', basis: 'label' });
  assert.deepEqual(named({ label: null, mdns_name: 'Living-room TV', hostname: 'tv', model: 'TV' }), { name: 'Living-room TV', basis: 'announced' });
  assert.deepEqual(named({ label: '', hostname: 'tv', mdns_model: 'X1', model: 'TV' }), { name: 'tv', basis: 'hostname' });
  assert.deepEqual(named({ mdns_model: 'MacBookPro18,3', model: 'Apple laptop' }), { name: 'MacBookPro18,3', basis: 'announced_model' });
  assert.deepEqual(named({ model: 'Apple laptop' }), { name: 'Apple laptop', basis: 'model' });
  assert.equal(named({ label: '', hostname: null }), null);
  assert.equal(named(undefined), null);
  // Only the owner's name is somebody's decision; every other basis says that it is not checked, or a guess.
  for (const [basis, words] of Object.entries(NAME_BASIS)) assert.equal(/Not checked\.|A guess\./.test(words), basis !== 'label', basis);

  // The trace page: the name that My Network shows, and what it rests on among the facts of the device.
  const tv = facts({ devices: [{ ip: '10.99.0.7', mac: '02:00:00:00:00:51', mdns_name: 'Living-room TV' }] });
  assert.equal(deviceName('10.99.0.7', tv), 'Living-room TV');
  const src = docFromFlow(flow(), tv).nodes.find((n) => n.kind === 'device')!;
  assert.equal(src.title, 'Living-room TV');
  assert.deepEqual(Object.fromEntries(src.facts!), { Address: '10.99.0.7', 'Its name': NAME_BASIS.announced });
  assert.equal(Object.fromEntries(docFromDetection(det(), tv).nodes[0].facts!)['Its name'], NAME_BASIS.announced);
  // A device with none of the five keeps its address and gets no such row.
  const bare = docFromFlow(flow(), facts({ devices: [{ ip: '10.99.0.7' }] })).nodes.find((n) => n.kind === 'device')!;
  assert.deepEqual([bare.title, Object.fromEntries(bare.facts!)], ['10.99.0.7', { Address: '10.99.0.7' }]);

  // No page keeps an order of its own.
  const src_ = (p: string) => readFileSync(new URL(`../../src/${p}`, import.meta.url), 'utf8');
  for (const p of ['components/NetworkLive.tsx', 'components/ObserveApp.tsx', 'components/LanAccessBlocked.tsx', 'store/story.ts', 'store/journey.ts']) {
    assert.ok(src_(p).includes('named('), `${p} takes the name from store/deviceNames.ts`);
    assert.doesNotMatch(src_(p), /\.label \|\| |\.mdns_name \|\| |\.hostname \|\| /, `${p} has no order of its own`);
  }
  // The five fields in the kernel source, and that the owner's name comes before the signed list.
  const mc = readFileSync(new URL('../../../kernel/kernel/src/mcstate.rs', import.meta.url), 'utf8');
  const pol = readFileSync(new URL('../../../kernel/kernel/src/devpolicy.rs', import.meta.url), 'utf8');
  for (const field of ['\\"hostname\\":', 'opt(out, "model", id.model)', 'opt(out, "mdns_name"', 'opt(out, "mdns_model"', '\\"label\\":']) assert.ok(mc.includes(field), `the device list writes ${field}`);
  assert.ok(mc.includes('crate::devpolicy::label_of(&l.mac, &mut lb)'), 'the label of a device row is the one of its hardware address');
  const owner = pol.indexOf('crate::ownerjournal::owner_label(mac, out)'), signed = pol.indexOf('t.binary_search_by(|e| e.mac.cmp(mac))', owner);
  assert.ok(owner > 0 && signed > owner, 'the owner\'s name first, then the signed device list');
});

test('a refused connection names the device by its hardware address, not by an address that has moved', () => {
  // The address of the last try belongs to another device by now; the device that tried has a new one.
  const f = facts({ devices: [{ ip: '10.99.0.7', mac: '02:00:00:00:00:99', hostname: 'phone' }, { ip: '10.99.0.23', mac: '02:00:00:00:00:51', label: 'Office laptop' }] });
  const d = docFromRefusal(refusal(), f, T);
  assert.equal(d.title, 'Office laptop to 192.168.1.50:631: refused');
  assert.deepEqual(d.nodes[0].facts, [['Address at the last try', '10.99.0.7'], ['Address now', '10.99.0.23'], ['Hardware address', '02:00:00:00:00:51'], ['Its name', NAME_BASIS.label]]);
  assert.equal(docFromRefusal(refusal({ device: 'aa:bb:cc:00:00:51' }), facts({ devices: [{ ip: '10.99.0.23', mac: 'AA:BB:CC:00:00:51', label: 'Office laptop' }] }), T).title, d.title,
    'a hardware address is compared without regard to case');
  // The device that tried is no longer in the list: the one that has its address now is not named in its place.
  const gone = facts({ devices: [{ ip: '10.99.0.7', mac: '02:00:00:00:00:99', hostname: 'phone' }] });
  const g = docFromRefusal(refusal(), gone, T);
  assert.equal(g.title, `${deviceName('10.99.0.7', { devices: [] })} to 192.168.1.50:631: refused`);
  assert.doesNotMatch(JSON.stringify(g), /phone/);
  assert.deepEqual(g.nodes[0].facts, [['Address at the last try', '10.99.0.7'], ['Hardware address', '02:00:00:00:00:51']]);
  // The list: the row goes with its device, under the address that the device has now.
  const rows = (device: string) => pickRows({ ...f, refused: { list: [refusal()], at: T } }, new Map(), { device }, T);
  assert.deepEqual(rows('10.99.0.23').map((r) => [r.from, r.fromIp, r.fromNow]), [['Office laptop', '10.99.0.7', '10.99.0.23']]);
  assert.deepEqual(rows('10.99.0.7'), [], 'not under the device that has the old address now');
  assert.equal(pickRows({ ...gone, refused: { list: [refusal()], at: T } }, new Map(), { device: '10.99.0.7' }, T).length, 1, 'a device that the list no longer knows: by the address it had');
});

test('a record is named after a device only when that device had the address then', () => {
  const lease = { ip: '10.99.0.7', mac: '02:00:00:00:00:51', hostname: 'new-phone', source: 'dhcp', first_seen: T - 600 };
  assert.deepEqual(holderAt([lease], '10.99.0.7', T - 7200), { earlier: true }, 'older than the lease: whoever had the address before, and no row says who');
  assert.deepEqual(holderAt([lease], '10.99.0.7', T - 600), { device: lease, earlier: false }, 'the second in which the lease starts is the device\'s');
  assert.deepEqual(holderAt([lease], '10.99.0.7'), { device: lease, earlier: false }, 'without a time: the device that has the address now');
  assert.deepEqual(holderAt([lease], '10.99.0.8', T), { device: undefined, earlier: false });
  // Only a lease can tell. For any other row `first_seen` is the first time the gateway saw the address.
  const host = { ...lease, source: undefined };
  assert.equal(holderAt([host], '10.99.0.7', T - 7200).device, host);
  assert.equal(holderAt([{ ...lease, first_seen: undefined }], '10.99.0.7', T - 7200).earlier, false);

  // The trace page: a detection from before the lease keeps its address and says why; one since then has the name.
  const f = facts({ devices: [lease] });
  const old = docFromDetection(det({ ts: T - 7200 }), f).nodes[0], fresh = docFromDetection(det({ ts: T - 60 }), f).nodes[0];
  assert.deepEqual([old.title, old.kind, Object.fromEntries(old.facts!)], ['10.99.0.7', 'device', { Address: '10.99.0.7', 'Who had it then': EARLIER_HOLDER }]);
  assert.deepEqual([fresh.title, Object.fromEntries(fresh.facts!)], ['new-phone', { Address: '10.99.0.7', 'Its name': NAME_BASIS.hostname }]);
  assert.match(EARLIER_HOLDER, /^Not known\./);
  const rows = pickRows({ ...f, detections: [det({ id: 'det:heqk:1', ts: T - 7200 }), det({ id: 'det:heqk:2', ts: T - 60 })] }, new Map(), {}, T);
  assert.deepEqual(rows.map((r) => [r.id, r.from]), [['det:heqk:2', 'new-phone'], ['det:heqk:1', '10.99.0.7']], 'the list, too');
  assert.equal(docFromFlow(flow({ ts: T - 7200 }), f).title, '10.99.0.7 to 203.0.113.9:443', 'a connection that started before the lease');
  assert.equal(docFromFlow(flow({ ts: T - 60 }), f).title, 'new-phone to 203.0.113.9:443');
  assert.equal(deviceName('10.99.0.7', f), 'new-phone', 'asked without a time, as the list of devices to choose from asks: the device that has it now');

  // The facts this rests on, in the kernel source, so that a change there is noticed here.
  const dh = readFileSync(new URL('../../../kernel/arch-aarch64/src/dhcpd.rs', import.meta.url), 'utf8');
  const mc = readFileSync(new URL('../../../kernel/kernel/src/mcstate.rs', import.meta.url), 'utf8');
  assert.equal(dh.split('self.leases[i] = Lease {').length - 1, 1, 'a lease is written in one place');
  assert.ok(dh.includes('self.leases[i] = Lease { used: true, mac: *mac, ip, expires: 0, first: self.now, last: self.now, ..LEASE0 };'), 'and it starts when it is written');
  assert.ok(dh.includes('ip[3] = pool_base[3].wrapping_add(i as u8);'), 'an address belongs to one slot of the table');
  assert.doesNotMatch(dh, /fn (restore|load)/, 'the lease table is not kept through a restart');
  assert.ok(mc.includes('ep(l.first), ep(l.last));'), 'first_seen of a lease row is the start of the lease');
  assert.ok(mc.includes('\\"source\\":\\"dhcp\\"'), 'a lease row says that it is one');
  assert.ok(mc.includes('\\"mac\\":null,\\"first_seen\\":{},\\"last_seen\\":{}}}'), 'a row that is no lease has no source');
  assert.ok(mc.includes('pub fn push_restored(&mut self, ev: &events::Event, epoch_ms: u64)'), 'detections of before a restart are listed again');
});

test('two records of one address are called one device\'s only when its lease covers both', () => {
  const lease = { ip: '10.99.0.7', mac: '02:00:00:00:00:51', hostname: 'new-phone', source: 'dhcp', first_seen: T - 600 };
  // The device's own rule allows one second, because a lease's times are whole seconds.
  assert.equal(holderAt([lease], '10.99.0.7', T - 601).earlier, false, 'one second before the lease starts: still the device\'s');
  assert.equal(holderAt([lease], '10.99.0.7', T - 601.5).earlier, true);
  assert.equal(oneHolder([lease], '10.99.0.7', T - 60, T - 300), true, 'both since the lease');
  assert.equal(oneHolder([lease], '10.99.0.7', T - 60, T - 7200), false, 'the lease started between them');
  assert.equal(oneHolder([lease], '10.99.0.7', T - 7200, T - 9000), false, 'both before it: nothing says who had the address');
  assert.equal(oneHolder([{ ...lease, source: undefined }], '10.99.0.7', T - 60, T - 7200), true, 'a row that is no lease tells nothing, as before');

  // Related detections: the same address is the same source only when the lease covers both.
  const old = det({ id: 'det:heqk:1', ts: T - 7200 }), mid = det({ id: 'det:heqk:2', ts: T - 300 }), fresh = det({ id: 'det:heqk:3', ts: T - 60 });
  const f = facts({ devices: [lease], detections: [fresh, mid, old] });
  const why = (d: ReturnType<typeof det>) => Object.fromEntries(docFromDetection(d, f).related!.map((r) => [r.id, r.why]));
  assert.deepEqual(why(fresh), {
    'det:heqk:2': 'Same source, destination and port. The device does not link the two.',
    'det:heqk:1': `Same address, destination and port. ${NEW_LEASE_BETWEEN} The device does not link the two.`,
  });
  assert.equal(why(old)['det:heqk:3'], `Same address, destination and port. ${NEW_LEASE_BETWEEN} The device does not link the two.`, 'from the older one, too');
  assert.match(NEW_LEASE_BETWEEN, /is not known/);

  // A refused connection carries the hardware address; a detection carries the address only.
  const toPrinter = (o = {}) => det({ dst_ip: '192.168.1.50', dst_port: 631, ...o });
  const refusedWhy = (devices: LiveFacts['devices']) => docFromRefusal(refusal(), facts({ devices, detections: [toPrinter({ id: 'det:heqk:8', ts: T - 60 }), toPrinter({ id: 'det:heqk:7', ts: T - 7200 })] }), T).related!.map((r) => r.why);
  assert.deepEqual(refusedWhy([lease]), [
    'Same device and destination. The device does not link the two.',
    `Same address and destination. ${NEW_LEASE_BETWEEN} The device does not link the two.`,
  ]);
  const gone = 'Same address and destination. Whether it was the same device is not known: the device that was refused does not have this address now. The device does not link the two.';
  assert.deepEqual(refusedWhy([{ ...lease, ip: '10.99.0.9' }]), [gone, gone], 'the refused device has another address now');
  assert.deepEqual(refusedWhy([{ ...lease, mac: '02:00:00:00:00:99' }]), [gone, gone], 'another device has the address now');
  assert.equal(refusedWhy([])[0], 'Same device and destination. The device does not link the two.', 'no device list: nothing tells otherwise, as before');

  // Linked evidence: the device builds an address's links from every detection it keeps from it, of any age.
  assert.equal(linkedName('10.99.0.7', f), '10.99.0.7', 'a detection from the address is older than the lease: no name');
  assert.equal(linkedEarlier('10.99.0.7', f), true);
  const since = facts({ devices: [lease], detections: [fresh, mid] });
  assert.deepEqual([linkedName('10.99.0.7', since), linkedEarlier('10.99.0.7', since)], ['new-phone', false], 'all since the lease: the name');
  assert.deepEqual([linkedName('10.99.0.7', facts({ devices: [lease] })), linkedEarlier('10.99.0.8', f)], ['new-phone', false], 'no detection from it: the device that has it now');
  assert.equal(linkedName('10.99.0.7', facts({ devices: [lease], detections: [det({ src_ip: '10.99.0.8', ts: T - 7200 })] })), 'new-phone', 'another address\'s old detection does not count');

  // The facts this rests on, in the kernel source.
  const mc = readFileSync(new URL('../../../kernel/kernel/src/mcstate.rs', import.meta.url), 'utf8');
  assert.ok(mc.includes('lease_age_s.saturating_add(1).saturating_mul(1000) >= det_age_ms'), 'the device allows one second for a lease\'s whole seconds');
  assert.ok(mc.includes('explain_lease_covers(self.lease_now.saturating_sub(l.first), det_age_ms)'), 'and has this rule for the network history of a detection');
  const parts = mc.slice(mc.indexOf('fn path_parts(&self, src: u32)'), mc.indexOf('fn path_json(&self, src: u32'));
  assert.ok(parts.includes('for i in 0..self.dlen {') && parts.includes('if d.src != src || rulecat::src_is_mac_hash(d.rule_id) {'), 'linked evidence: every kept detection from the address, of any age');
  assert.doesNotMatch(parts, /ts_ms|lease/, 'and no time or lease is looked at there');
  assert.ok(mc.includes('\\"type\\":\\"has_address\\",\\"dst\\":\\"ip:{}\\"'), 'beside them stands the device that has the address now');
});

test('a join names a port only where the records have one', () => {
  const ping = flow({ id: 'flow:heqk:6:88', proto: 'icmp', src_port: 0, dst_port: 0 });
  const bare = det({ rule_msg: 'Ping sweep (PASS, observe)', dst_port: 0 });
  const d = docFromDetection(bare, facts({ flows: [ping], detections: [bare, det({ id: 'det:heqk:6', dst_port: 0 })] }));
  const join = d.events.find((e) => e.to === 'nat')!;
  assert.equal(join.evidence, 'inferred');
  assert.match(join.why, /to the same address is in the connection table/);
  assert.doesNotMatch(JSON.stringify(d), /and port/);
  assert.deepEqual(d.related!.map((r) => r.why.split('.')[0]), ['Same device and destination', 'Same source and destination']);
  assert.match(docFromFlow(ping, facts({ detections: [bare] })).related![0].why, /^Same device and destination\. /);
  // With a port, as before.
  assert.match(docFromFlow(flow(), facts({ detections: [det()] })).related![0].why, /^Same device, destination and port\. /);
  assert.match(docFromDetection(det({ rule_msg: 'Beacon (PASS, observe)' }), facts({ flows: [flow()] })).events.find((e) => e.to === 'nat')!.why, /to the same address and port is in the connection table/);
  // And never across: a record without a port is not joined to a connection that has one.
  assert.equal(docFromDetection(bare, facts({ flows: [flow()] })).events.some((e) => e.to === 'nat'), false);
});

test('blocked: the journey ends at the decision and names the destination only in words', () => {
  const j = buildJourney(docFromDetection(det(), facts({ flows: [flow()] })));
  assert.equal(j.end, 'blocked');
  assert.equal(j.endNode, 'rule:1200113');
  assert.ok(!j.nodes.some((n) => n.kind === 'destination' || n.kind === 'gap'));
  assert.match(j.note!, /203\.0\.113\.9:443/);
});

test('a drop that only keeps a limit is dropped, not blocked', () => {
  assert.equal(buildJourney(docFromDetection(det({ rule_msg: 'Too many (DROP, ratelimit_enforced)' }), facts())).end, 'dropped');
  assert.equal(buildJourney(docFromDetection(det({ rule_msg: 'Shed (DROP, framedrop)', category: 'resource_shed' }), facts())).end, 'dropped');
});

test('nothing is drawn after a stop, even when a record says so', () => {
  const j = buildJourney(doc([evt({ id: '1' }), evt({ id: '2', from: 'b', to: 'c' })], { nodes: [{ id: 'a', kind: 'device', title: 'A' }, { id: 'b', kind: 'check', title: 'B', stop: 'blocked' }, { id: 'c', kind: 'destination', title: 'C' }] }));
  assert.deepEqual(j.steps.map((s) => s.to), ['b']);
  assert.equal(j.end, 'blocked');
});

test('a detection that let the traffic pass joins a matching connection only as inferred', () => {
  const j = buildJourney(docFromDetection(det({ rule_msg: 'Beacon (PASS, observe)' }), facts({ flows: [flow(), flow({ id: 'flow:heqk:4:9', ts: T - 500 })] })));
  const join = j.steps.find((s) => s.to === 'nat')!;
  assert.equal(join.evidence, 'inferred');
  assert.match(join.why, /2 match/);
  const alone = buildJourney(docFromDetection(det({ rule_msg: 'Beacon (PASS, observe)' }), facts()));
  assert.equal(alone.end, 'unknown');
  assert.equal(alone.steps.at(-1)!.evidence, 'unknown');
});

test('no promotion: an inferred record stays beside the observed one', () => {
  const guess = evt({ id: 'g', evidence: 'inferred', why: 'guess' });
  const j = buildJourney(doc([guess, evt({ id: 'o', ts: T + 1 })]));
  assert.equal(j.steps.length, 1);
  assert.equal(j.steps[0].evidence, 'observed');
  assert.deepEqual(j.steps[0].records, ['o']);
  assert.deepEqual(j.steps[0].weaker, [guess]);
  assert.equal(guess.evidence, 'inferred');
});

test('a repeated record counts once and a late one takes its place in time', () => {
  const j = demo('late');
  assert.equal(j.duplicates, 1);
  assert.equal(j.late, 1);
  assert.deepEqual(j.steps.map((s) => s.verb), ['sent to', 'checked by', 'translated', 'dropped at']);
  assert.equal(j.end, 'dropped');
});

test('demos: labelled as demo, documentation addresses only, same picture every time', () => {
  for (const d of demos(T)) {
    assert.equal(d.doc.mode, 'demo');
    assert.match(d.doc.id, /^demo:/);
    assert.ok(d.doc.events.every((e) => e.id.startsWith('demo:')));
    const out = JSON.stringify(d.doc).match(/\b\d+\.\d+\.\d+\.\d+\b/g)!.filter((ip) => !ip.startsWith('10.66.'));
    assert.ok(out.every((ip) => /^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(ip)), d.key);
  }
  assert.deepEqual(demos(T), demos(T));
});

test('demos: how each one ends', () => {
  assert.deepEqual(demos(T).map((d) => [d.key, buildJourney(d.doc).end]), [['answered', 'answered'], ['blocked', 'blocked'], ['flagged', 'answered'], ['multihop', 'answered'], ['unknown', 'sent'], ['late', 'dropped']]);
  const many = demo('multihop');
  assert.ok(many.steps.filter((s) => !s.alt).every((s) => s.ts !== null && s.records.length > 0), 'each hop taken has a time and a record');
  assert.equal(many.steps.filter((s) => s.alt).length, 2);
  assert.equal(many.total, 8, 'the path not taken is not counted');
  assert.equal(demo('unknown').counts.unknown, 1);
});

test('fold: steps inside the gateway hide, the rest keep their id and class', () => {
  const j = demo('answered');
  const f = fold(j, new Set(['gateway']));
  assert.deepEqual(f.nodes.map((n) => n.id), ['ip:10.66.0.21', 'group:gateway', 'link', 'dst']);
  assert.equal(f.nodes[1].inside, 2);
  const kept = new Map(j.steps.map((s) => [s.id, s.evidence]));
  assert.ok(f.steps.every((s) => kept.get(s.id) === s.evidence));
  assert.equal(fold(demo('blocked'), new Set(['gateway'])).nodes[1].stop, 'blocked');
});

test('follow: before and after a box, without the answer', () => {
  const j = demo('answered');
  assert.equal(follow(j, 'checks', 'up').size, 2);
  assert.equal(follow(j, 'checks', 'down').size, 3);
});

test('filter: class and time', () => {
  const j = demo('unknown');
  const all = new Set(['verified', 'observed', 'declared', 'inferred', 'unknown'] as const);
  assert.equal(j.steps.filter((s) => passes(j, s, { classes: all, windowS: 0 })).length, j.steps.length);
  assert.equal(j.steps.filter((s) => passes(j, s, { classes: new Set(['observed']), windowS: 0 })).length, 3);
  assert.ok(j.steps.filter((s) => passes(j, s, { classes: all, windowS: 60 })).every((s) => s.ts !== null));
});

test('playback: forward, back, and it stops at either end', () => {
  let p: Play = start({ at: 2, playing: false, dir: 1, speed: 1 }, 3, 1);
  assert.deepEqual([p.at, p.playing], [-1, true], 'play from the end starts again');
  for (let i = 0; i < 3; i++) p = advance(p, 3);
  assert.deepEqual([p.at, p.playing], [2, false]);
  p = start(p, 3, -1);
  for (let i = 0; i < 3; i++) p = advance(p, 3);
  assert.deepEqual([p.at, p.playing], [-1, false]);
});

test('live update: the end stays the end, a chosen step stays chosen when its class changes', () => {
  const a = buildJourney(docFromFlow(flow({ resp_bytes: 0 }), facts())).steps, b = buildJourney(docFromFlow(flow(), facts())).steps;
  const out = a.find((s) => s.to === 'dest')!;
  assert.equal(carry(a, b, a.length - 1, null).at, b.length - 1);
  assert.equal(carry(a, b, 1, null).at, 1);
  const c = carry(a, b, 1, out.id);
  assert.notEqual(c.chosen, out.id);
  assert.equal(b.find((s) => s.id === c.chosen)!.evidence, 'inferred');
  assert.equal(carry(a, b, 1, 'ip:10.99.0.7').chosen, 'ip:10.99.0.7', 'a chosen box is left alone');
});

test('a detection is joined only to a connection that was already there, and nothing after the join is called seen', () => {
  const d = det({ rule_msg: 'Beaconing (PASS, behavioural)', src_ip: '10.99.0.7', dst_ip: '203.0.113.9', dst_port: 443 });
  const later = buildJourney(docFromDetection(d, facts({ flows: [flow({ ts: d.ts + 86400 })] })));
  assert.equal(later.end, 'unknown');
  assert.ok(later.nodes.some((n) => n.id === 'after'));
  const joined = buildJourney(docFromDetection(d, facts({ flows: [flow({ ts: d.ts - 5 })] })));
  const rule = joined.nodes.findIndex((n) => n.id.startsWith('rule:'));
  for (const s of joined.steps.filter((x) => joined.nodes.findIndex((n) => n.id === x.from) >= rule)) assert.notEqual(s.evidence, 'observed', s.verb);
  assert.notEqual(joined.end, 'answered');
  assert.equal(docFromFlow(flow({ ts: d.ts + 86400 }), facts({ detections: [d] })).related!.length, 0);
});

test('a detection that names no address draws no traffic and is not offered', () => {
  const d = det({ src_ip: '', dst_ip: '', dst_port: 0, rule_msg: 'A part of the system keeps failing (PASS, observe)' });
  const j = buildJourney(docFromDetection(d, facts()));
  assert.equal(j.steps[0].evidence, 'unknown');
  assert.equal(j.end, 'unknown');
  assert.doesNotMatch(j.steps.map((s) => s.why).join(' '), /traffic was let through|traffic from this address/);
  assert.equal(pickRows(facts({ detections: [d] }), new Map(), {}, 0).length, 0);
  const v6 = docFromDetection(det({ src_ip: '248.1.2.3', src_device: '02:00:00:00:00:01' } as object), facts());
  assert.match(v6.nodes[0].title, /02:00:00:00:00:01/);
  assert.doesNotMatch(JSON.stringify(v6.nodes.map((n) => ({ ...n, graphId: '' }))) + v6.source, /248\.1\.2\.3/);
  assert.equal(v6.nodes[0].graphId, 'ip:248.1.2.3', 'the evidence graph knows it by that number');
});

test('the answer is not pinned on an address, and a new address keeps the box', () => {
  const a = buildJourney(docFromFlow(flow(), facts())), b = buildJourney(docFromFlow(flow({ dst_ip: '198.51.100.4' }), facts()));
  const back = a.steps.find((s) => s.back)!;
  assert.equal(a.nodes.find((n) => n.id === back.from)!.kind, 'gap');
  assert.equal(a.end, 'answered');
  assert.deepEqual(a.nodes.map((n) => n.id), b.nodes.map((n) => n.id));
});

test('history never claims recent activity', () => {
  assert.match(docFromFlow(flow({ conn_state: 'active' }), facts(), 1000).lastSeenText!, /^Last listed /);
});

test('blocked: nothing is drawn however far past the stop a record is', () => {
  const n = (id: string, stop?: 'blocked') => ({ id, kind: 'check' as const, title: id, stop });
  const e = (from: string, to: string) => ({ id: `${from}${to}`, ts: 1, from, to, verb: 'x', evidence: 'observed' as const, confidence: null, source: 's', why: 'w' });
  const j = buildJourney({ format: 'hookprobe.path/1', id: 't', mode: 'live', title: '', proto: '', source: '', destination: '',
    nodes: [n('a'), n('b', 'blocked'), n('c'), n('d')], events: [e('a', 'b'), e('b', 'c'), e('c', 'd')] });
  assert.deepEqual(j.steps.map((s) => s.to), ['b']);
  assert.deepEqual(j.nodes.map((x) => x.id), ['a', 'b']);
});

test('live rows: kept when gone, never set back by an answer that was overtaken, bounded', () => {
  let m = keepFlows(new Map(), [flow()], 1);
  m = keepFlows(m, [flow({ resp_bytes: 10 })], 2);
  assert.equal(m.get('flow:heqk:3:77')!.row.resp_bytes, 5000);
  m = keepFlows(m, [flow({ id: 'b' }), flow({ id: 'b' })], 3);
  assert.equal(m.get('flow:heqk:3:77')!.gone, true);
  assert.equal(m.size, 2);
  assert.equal(keepFlows(m, [], 4, 1).size, 1);
});

test('picker: device, destination, protocol, time and text', () => {
  const f = facts({ detections: [det()] });
  const kept = keepFlows(new Map(), [flow(), flow({ id: 'x', src_ip: '10.99.0.8', proto: 'udp', ts: T - 5000 })], T);
  assert.equal(pickRows(f, kept, {}, T).length, 3);
  assert.equal(pickRows(f, kept, { device: '10.99.0.8' }, T).length, 1);
  assert.equal(pickRows(f, kept, { destination: '203.0.113.9' }, T).length, 3);
  assert.equal(pickRows(f, kept, { destination: '203.0.113' }, T).length, 0, 'a shorter address is not a match');
  assert.equal(pickRows(f, kept, { proto: 'udp' }, T).length, 1);
  assert.equal(pickRows(f, kept, { windowS: 60 }, T).length, 2);
  assert.equal(pickRows(f, kept, { text: 'laptop' }, T).length, 2);
});

test('an address is inside, outside, or not known', () => {
  assert.equal(isInside('10.99.0.7', '10.99.0.0/24'), true);
  assert.equal(isInside('203.0.113.9', '10.99.0.0/24'), false);
  assert.equal(isInside('10.99.0.7', undefined), null);
});

test('layout: boxes never overlap, the path runs one way, every step has a line', () => {
  for (const d of demos(T)) for (const dir of ['row', 'column'] as const) for (const folded of [new Set<string>(), new Set(['gateway'])]) {
    const f = fold(buildJourney(d.doc), folded);
    const p = layout(f.nodes, f.steps, dir);
    const b = Object.values(p.boxes);
    for (let i = 0; i < b.length; i++) for (let k = i + 1; k < b.length; k++) {
      assert.ok(b[i].x + b[i].w <= b[k].x || b[k].x + b[k].w <= b[i].x || b[i].y + b[i].h <= b[k].y || b[k].y + b[k].h <= b[i].y, `${d.key} ${dir}`);
    }
    for (const s of f.steps) {
      const w = p.wires[s.id];
      assert.ok(w, s.id);
      assert.ok(w.hit.w >= 44 && w.hit.h >= 44, 'a step can be tapped');
      assert.ok(w.hit.x >= 0 && w.hit.y >= 0 && w.hit.x + w.hit.w <= p.width && w.hit.y + w.hit.h <= p.height, `${d.key} ${dir} ${s.verb}: label inside the picture`);
    }
    for (const x of b) assert.ok(x.x + x.w <= p.width && x.y + x.h <= p.height);
    if (dir === 'column') assert.ok(p.width <= 358, `${d.key}: ${p.width} px fits a 390 px phone`);
  }
});

test('the kernel still writes the words this page reads', () => {
  const src = readFileSync(new URL('../../../kernel/kernel/src/mcstate.rs', import.meta.url), 'utf8');
  for (const w of ['flow:heqk:{}:{}', '\\"conn_state\\"', '\\"orig_bytes\\"', '\\"resp_bytes\\"', '"ratelimit_enforced"', '"framedrop"', '"quarantine"', '"resource_shed"']) assert.ok(src.includes(w), w);
});

test('demos: a router found by a path test is inferred, a second HookProbe node is observed', () => {
  const j = demo('multihop');
  const by = Object.fromEntries(j.steps.filter((s) => !s.alt).map((s) => [s.verb, s]));
  assert.equal(by['received by'].evidence, 'observed');
  assert.equal(by['received by'].source, 'Building gateway');
  assert.equal(by['next hop'].evidence, 'inferred');
  assert.ok(demos(T).every((d) => d.doc.events.every((e) => e.source !== 'Path test' || e.evidence === 'inferred')));
});

test('demos: lookup, connection, detection, decision and outcome, and the lookup is joined only as inferred', () => {
  const j = demo('flagged');
  assert.deepEqual(j.steps.map((s) => s.verb), ['looked up', 'then connected', 'matched', 'let through', 'sent out', 'reached', 'answered']);
  assert.equal(j.steps[1].evidence, 'inferred');
  assert.equal(j.nodes.find((n) => n.id === 'rule')!.severity, 'medium');
});

test('severity: as the record says, also on the folded box', () => {
  const live = (severity: number) => buildJourney(docFromDetection(det({ severity }), facts())).nodes.at(-1)!.severity;
  assert.deepEqual([1, 2, 3, 4, 5].map(live), ['critical', 'high', 'medium', 'low', 'low']);
  assert.equal(fold(demo('blocked'), new Set(['gateway'])).nodes[1].severity, 'high');
  assert.ok(buildJourney(docFromFlow(flow(), facts())).nodes.every((n) => !n.severity), 'a connection has none');
});

test('the moving point: one step on, one step back, and nothing for a jump', () => {
  const s = demo('answered').steps;
  assert.deepEqual(moved(s, 1, 2), { id: s[2].id, dir: 1 });
  assert.deepEqual(moved(s, 2, 1), { id: s[2].id, dir: -1 });
  assert.deepEqual(moved(s, 0, -1), { id: s[0].id, dir: -1 });
  assert.equal(moved(s, 0, 4), null);
  assert.equal(moved(s, 2, 2), null);
  assert.equal(moved(s, s.length - 1, s.length), null);
});

test('a box says when it was recorded and by what; a gap has no record', () => {
  const j = demo('unknown');
  assert.deepEqual(seenAt(j.steps, 'dst'), { first: null, last: null, records: [] });
  const gw = seenAt(demo('answered').steps, 'gw');
  assert.equal(gw.first, T - 300);
  assert.equal(gw.last, T - 300 + 0.031);
  assert.deepEqual(gw.records, ['demo:101', 'demo:102', 'demo:106']);
  assert.deepEqual(['answered', 'reached'].map((v) => wayOf(demo('answered').steps.find((s) => s.verb === v)!)), ['Way back', 'Way out']);
});

// ── the evidence graph, link after link (store/graphWalk.ts) ─────────────────────────────────────
const around = (ip: string, rules: number[], targets: string[]): Answer => ({
  nodes: [{ id: `ip:${ip}`, type: 'Device', label: ip }, ...rules.map((r) => ({ id: `rule:${r}`, type: 'Threat', label: `Rule ${r}` })), ...targets.map((t) => ({ id: `conn:${t}`, type: 'Connection', label: t }))],
  edges: [...targets.map((t) => ({ src: `ip:${ip}`, type: 'connected_to', dst: `conn:${t}` })), ...rules.map((r) => ({ src: `rule:${r}`, type: 'detected_on', dst: `ip:${ip}` }))],
} as Answer);
const firedOn = (rule: number, ips: string[]): Answer => ({ nodes: [{ id: `rule:${rule}`, type: 'Threat', label: `Rule ${rule}` }], edges: ips.map((ip) => ({ src: `rule:${rule}`, type: 'detected_on', dst: `ip:${ip}` })) } as Answer);
const openAll = (w: Walk, answer: (id: string) => Answer | null, max = 1000): Walk => { for (let n = 0; n < max && openable(w).length; n++) { const id = openable(w)[0]; w = takeAnswer(w, id, answer(id)); } return w; };
const pairs = (w: Walk) => w.opened.flatMap((o) => o.links).map((l) => `${l.src}|${l.type}|${l.dst}`);

test('graph walk: only the chosen item is opened, never what lies behind it', () => {
  const net: Record<string, Answer> = { 'ip:10.99.0.7': around('10.99.0.7', [1], ['203.0.113.9:443']), 'rule:1': firedOn(1, ['10.99.0.7', '10.99.0.8']), 'ip:10.99.0.8': around('10.99.0.8', [1, 2], ['198.51.100.4:22', '203.0.113.9:443']) };
  let w = takeAnswer(beginWalk('ip:10.99.0.7'), 'ip:10.99.0.7', net['ip:10.99.0.7']);
  assert.deepEqual(openable(w), ['rule:1'], 'a target cannot be opened, and nothing was opened by itself');
  assert.equal(w.hops.has('ip:10.99.0.8'), false);
  w = takeAnswer(w, 'rule:1', net['rule:1']);
  assert.deepEqual(w.opened[1].links.map((l) => l.dst), ['ip:10.99.0.8'], 'the way back is not listed twice');
  w = takeAnswer(w, 'ip:10.99.0.8', net['ip:10.99.0.8']);
  assert.deepEqual([w.hops.get('ip:10.99.0.8'), w.hops.get('conn:198.51.100.4:22')], [2, 3]);
  assert.equal(new Set(pairs(w)).size, pairs(w).length, 'a link is listed once');
  assert.ok(pairs(w).includes('ip:10.99.0.8|connected_to|conn:203.0.113.9:443'), 'a second way to the same place is kept');
  const written = new Set(Object.values(net).flatMap((a) => a.edges).map((e) => `${e.src}|${e.type}|${e.dst}`));
  assert.ok(pairs(w).every((l) => written.has(l)), 'no link that the device did not write');
});

test('graph walk: a circle ends, a stranger in an answer is left out, and nothing is offered twice', () => {
  const net: Record<string, Answer> = { 'ip:10.99.0.7': around('10.99.0.7', [1], []), 'rule:1': firedOn(1, ['10.99.0.7', '10.99.0.8']), 'ip:10.99.0.8': around('10.99.0.8', [1], []) };
  const w = openAll(beginWalk('ip:10.99.0.7'), (id) => net[id] ?? null);
  assert.deepEqual(w.opened.map((o) => o.id), ['ip:10.99.0.7', 'rule:1', 'ip:10.99.0.8']);
  assert.deepEqual(w.opened[2].links, [], 'opened, and it held nothing new');
  assert.equal(takeAnswer(beginWalk('ip:10.99.0.7'), 'ip:10.99.0.7', firedOn(9, ['10.99.0.99'])).hops.size, 1, 'a link that does not touch what was asked about');
});

test('graph walk: bounded in depth and size, and it says so', () => {
  // Every address has its own next rule, and every rule leads to new addresses: without limits this never ends.
  let made = 0;
  const endless = (n: number) => (id: string): Answer => (id.startsWith('ip:') ? around(id.slice(3), [1000 + (made += 1)], []) : firedOn(Number(id.slice(5)), Array.from({ length: n }, () => { made += 1; return `10.${made >> 16}.${(made >> 8) & 255}.${made & 255}`; })));
  const deep = openAll(beginWalk('ip:10.99.0.7'), endless(2)), wide = openAll(beginWalk('ip:10.99.0.7'), endless(15));
  for (const w of [deep, wide]) { assert.equal(openable(w).length, 0, 'it ends'); assert.ok(w.hops.size <= WALK.nodes && Math.max(...w.hops.values()) <= WALK.depth); }
  assert.ok(tooFar(deep) && !deep.cut);
  assert.ok(wide.cut);
});

test('graph walk: no answer is not an empty graph, and a full answer may have been cut', () => {
  const start = beginWalk('ip:10.99.0.7'), ask = (a: Answer | null | 'failed') => takeAnswer(start, 'ip:10.99.0.7', a);
  assert.equal(ask('failed').failed, 'ip:10.99.0.7');
  assert.deepEqual(openable(ask('failed')), ['ip:10.99.0.7'], 'it can be asked again');
  assert.deepEqual([ask(null).failed, openable(ask(null)).length], [null, 0]);
  assert.equal(takeAnswer(ask('failed'), 'ip:10.99.0.7', null).failed, null);
  const full = (n: number) => ask(around('10.99.0.7', Array.from({ length: n }, (_, i) => i + 1), [])).opened[0].full;
  assert.deepEqual([full(ANSWER_MAX.rules), full(ANSWER_MAX.rules - 1)], [true, false]);
  // the device's own word (`truncated`, K6 of the kernel request) goes before the page's reading of the lengths, both ways
  const opened = (n: number, truncated?: unknown) => ask({ ...around('10.99.0.7', Array.from({ length: n }, (_, i) => i + 1), []), truncated }).opened[0];
  assert.deepEqual([opened(ANSWER_MAX.rules, false).full, opened(ANSWER_MAX.rules, false).told], [false, true], 'a list as long as it can be, which the device says is whole, is whole');
  assert.deepEqual([opened(1, true).full, opened(1, true).told], [true, true], 'a short list that the device says it cut was cut');
  assert.deepEqual([opened(ANSWER_MAX.rules).told, opened(ANSWER_MAX.rules, 'yes').told, opened(ANSWER_MAX.rules, 'yes').full, opened(1, 1).full], [false, false, true, false], 'a word that is not true or false is no word: the lengths decide');
  const kernel = readFileSync(new URL('../../../kernel/kernel/src/mcstate.rs', import.meta.url), 'utf8');
  for (const w of [`[u16; ${ANSWER_MAX.rules}], usize, [(u32, u16); ${ANSWER_MAX.targets}]`, `let mut srcs = [0u32; ${ANSWER_MAX.sources}]`, 'has_address', 'connected_to', 'detected_on']) assert.ok(kernel.includes(w), w);
});

test('an IPv6 source is never shown with the number that stands for it as if it were an address', () => {
  assert.deepEqual([standIn('243.17.4.9')?.kind, standIn('248.1.2.3')?.kind, standIn('239.1.2.3'), standIn('10.0.0.1'), standIn('')], ['source', 'device', null, null, null]);
  assert.notEqual(sourceText('243.17.4.9'), sourceText('243.17.4.10'), 'two of them stay apart');
  for (const [ip, kind] of [['243.17.4.9', 'outside'], ['248.1.2.3', 'device']] as const) {
    const d = det({ src_ip: ip }), doc = docFromDetection(d, facts());
    assert.equal(doc.nodes[0].kind, kind);
    assert.ok(!(JSON.stringify(doc.nodes.map((n) => ({ ...n, id: '', graphId: '' }))) + doc.source + doc.title).includes(ip));
    assert.ok(!pickRows(facts({ detections: [d] }), new Map(), {}, 0)[0].from.includes(ip));
  }
  assert.equal(deviceName('248.1.2.3', facts({ detections: [det({ src_ip: '248.1.2.3', src_device: '02:00:00:00:00:01' })] })), 'Device 02:00:00:00:00:01');
});

test('a time of another day carries its date, and one from before the clock was set says so', () => {
  const at = (y: number, m: number, d: number, h: number) => new Date(y, m, d, h, 2, 11).getTime() / 1000;
  const today = at(2026, 11, 30, 9);
  assert.equal(stamp(at(2026, 11, 30, 19), today), '19:02:11');
  assert.equal(stamp(at(2026, 11, 27, 19), today), '27 Dec 19:02:11');
  assert.equal(stamp(at(2025, 11, 30, 19), today), '30 Dec 2025 19:02:11');
  assert.match(stamp(72, today), /clock not set$/);
});

test('a detection is found by what it is, because its number is given out again after a restart', () => {
  const scan = det({ id: 'det:heqk:7', ts: T, rule_id: 1200113 }), beacon = det({ id: 'det:heqk:7', ts: T - 5000, rule_id: 1200116, src_ip: '10.99.0.12' });
  assert.equal(findDetection([scan], 'det:heqk:7')?.rule_id, 1200113);
  assert.equal(findDetection([beacon], 'det:heqk:7', scan), undefined, 'another record under the same number is not it');
  assert.equal(findDetection([beacon, { ...scan, id: 'det:heqk:2' }], 'det:heqk:7', scan)?.id, 'det:heqk:2', 'the same record under its new number');
  assert.equal(findDetection([{ ...scan, ts: T + 1.5 }], 'det:heqk:7', scan)?.id, 'det:heqk:7', 'the clock was set a little: still the same record');
  assert.equal(findDetection([scan], 'det:heqk:7', { ...scan, ts: 40 })?.id, 'det:heqk:7', 'the clock was set for the first time');
  assert.equal(findDetection([beacon, { ...scan, id: 'det:heqk:2' }], 'det:heqk:7', { ts: T })?.id, 'det:heqk:2', 'a saved link: by its time');
  assert.equal(findDetection([beacon], 'det:heqk:7', { ts: T }), undefined);
});

test('a detection keeps its path when its connection ends, and never claims one from after its end', () => {
  const d = det({ rule_msg: 'Beaconing (PASS, observe)' }), row = flow({ src_ip: d.src_ip, dst_ip: d.dst_ip, dst_port: d.dst_port, ts: d.ts - 60 });
  const now = buildJourney(docFromDetection(d, facts({ flows: [row] })));
  const later = buildJourney(docFromDetection(d, facts({ past: [{ row, listedAt: d.ts + 5, gone: true }] })));
  assert.deepEqual(later.nodes.map((n) => n.id), now.nodes.map((n) => n.id));
  assert.ok(later.steps.slice(2).every((s) => s.evidence === 'inferred' || s.evidence === 'unknown'), 'still only concluded');
  assert.match(later.steps.map((s) => s.why).join(' '), /has ended/);
  assert.equal(later.related[0].id, row.id, 'the connection is offered');
  const before = buildJourney(docFromDetection(d, facts({ past: [{ row, listedAt: d.ts - 100, gone: true }] })));
  assert.equal(before.endNode, 'after');
});

test('a decision that was not recorded is not called "let through"', () => {
  const d = det({ rule_msg: 'A rule with a very long name (DROP, qua' });
  const j = buildJourney(docFromDetection(d, facts({ flows: [flow({ src_ip: d.src_ip, dst_ip: d.dst_ip, dst_port: d.dst_port, ts: d.ts - 9 })] })));
  assert.equal(j.end, 'unknown');
  assert.equal(j.endNode, 'after');
  assert.doesNotMatch(j.steps.map((s) => s.why).join(' '), /that the traffic was let through/);
  assert.match(pickRows(facts({ detections: [d] }), new Map(), {}, 0)[0].result, /^Decision not reported: /);
});

test('other detections of the same traffic are related', () => {
  const a = det({ id: 'det:heqk:1' }), b = det({ id: 'det:heqk:2' }), c = det({ id: 'det:heqk:3', dst_port: 8443 });
  assert.deepEqual(docFromDetection(a, facts({ detections: [a, b, c] })).related!.map((r) => r.id), ['det:heqk:2']);
});

test('follow: a folded gateway loses nothing that came before or after it', () => {
  const j = demo('answered');
  assert.deepEqual(membersOf(j, 'group:gateway'), ['gw', 'checks', 'nat']);
  assert.equal(follow(j, membersOf(j, 'dst'), 'up').size, 5, 'the steps inside the gateway are on the way');
  assert.equal(follow(j, membersOf(j, 'group:gateway'), 'up').size, 1);
  assert.equal(follow(j, membersOf(j, 'group:gateway'), 'down').size, 2);
});

test('a detection is joined to the connection of its frame when the device names protocol and source port', () => {
  const pass = (o = {}) => det({ rule_id: 1200002, rule_msg: 'Telnet (PASS, signature)', ts: T, ...o });
  // Three connections of one device to one place. The closest in time is not the one the frame belonged to.
  const rows = [flow({ id: 'flow:heqk:1:10', ts: T - 30, src_port: 51000 }), flow({ id: 'flow:heqk:2:20', ts: T - 1, src_port: 51001 }), flow({ id: 'flow:heqk:3:30', ts: T - 9, src_port: 51002, proto: 'udp' })];
  const f = facts({ flows: rows });
  const joined = (d: ReturnType<typeof det>, ff = f) => { const doc = docFromDetection(d, ff); return { doc, row: doc.related?.find((r) => r.id.startsWith('flow:'))?.id, step: doc.events.find((e) => e.verb === 'probably'), gap: doc.events.find((e) => e.to === 'after') }; };

  assert.deepEqual(frameOf(pass()), { proto: '', port: 0, join: 'unsaid' });
  assert.deepEqual(frameOf(pass({ proto: 'tcp', src_port: 51000 })), { proto: 'tcp', port: 51000, join: 'ports' });
  assert.equal(frameOf(pass({ proto: 'tcp' })).join, 'none');
  assert.equal(frameOf(pass({ proto: 'udp', src_port: 0 })).join, 'none');
  assert.deepEqual(frameOf(pass({ proto: 'icmp', src_port: 7 })), { proto: 'icmp', port: 0, join: 'protocol' }, 'a ping has no port, whatever the answer carries');
  assert.equal(frameOf(pass({ proto: 'ip' })).join, 'protocol');
  assert.equal(frameOf(pass({ src_port: 51000 })).join, 'unsaid', 'a port without a protocol tells nothing');

  // Not said: as before, by address and port, and the closest in time.
  const loose = joined(pass());
  assert.equal(loose.row, 'flow:heqk:2:20');
  assert.match(loose.step!.why, /^A connection from the same device to the same address and port is in the connection table \(3 match; the closest in time is shown\)\. The device does not say that it is the same traffic\.$/);
  assert.equal(loose.doc.proto, 'tcp, if it is the same connection');
  assert.equal(loose.doc.source, '10.99.0.7');

  // Said: the row of that port, and it stays a join of this page.
  const exact = joined(pass({ proto: 'tcp', src_port: 51000 }));
  assert.equal(exact.row, 'flow:heqk:1:10');
  assert.equal(exact.step!.evidence, 'inferred');
  assert.equal(exact.step!.why, 'A connection with the same protocol, addresses and ports is in the connection table. The device does not say that it is the same traffic.');
  assert.equal(exact.doc.related![0].why, 'Same device, protocol, ports and destination. The device does not link the two.');
  assert.equal(exact.doc.proto, 'tcp', 'the protocol is the record\'s own word, with no "if"');
  assert.equal(exact.doc.source, '10.99.0.7:51000');
  const rule = exact.doc.nodes.find((n) => n.id.startsWith('rule:'))!;
  assert.deepEqual(rule.facts!.filter(([k]) => k === 'Protocol' || k === 'Source port'), [['Protocol', 'tcp'], ['Source port', '51000']]);
  assert.equal(buildJourney(exact.doc).steps.some((s, i) => i > 2 && s.evidence === 'observed'), false, 'nothing after the join is called observed');
  assert.equal(joined(pass({ proto: 'udp', src_port: 51002 })).row, 'flow:heqk:3:30', 'the protocol is compared too');

  // The same port and another protocol, or a port that no row has: no join.
  for (const o of [{ proto: 'udp', src_port: 51000 }, { proto: 'tcp', src_port: 40000 }]) {
    const none = joined(pass(o));
    assert.equal(none.row, undefined);
    assert.equal(none.gap!.why, 'The detection says the traffic was let through. No connection in the table matches it now.');
  }
  // TCP or UDP and no port: the record is about another address than the frame's sender, or the ports could not be read.
  const blind = joined(pass({ proto: 'tcp' }));
  assert.equal(blind.row, undefined);
  assert.equal(blind.gap!.evidence, 'unknown');
  assert.match(blind.gap!.why, /It names the protocol and no source port, so the page cannot tell which connection it was\.$/);
  assert.equal(blind.doc.source, '10.99.0.7');
  // The port's row shows another place: a row is one for each port of a device, and shows the first place it sent to.
  const moved_ = joined(pass({ proto: 'tcp', src_port: 51000 }), facts({ flows: [flow({ src_port: 51000, ts: T - 30, dst_ip: '198.51.100.4' })] }));
  assert.equal(moved_.row, undefined);
  assert.match(moved_.gap!.why, /a row for the same port of the device, with another destination: a row is one for each port of a device and shows the first place that port sent to\.$/);
  // A row that began after the detection is a later connection on the same port.
  assert.equal(joined(pass({ proto: 'tcp', src_port: 51000 }), facts({ flows: [flow({ src_port: 51000, ts: T + 60 })] })).row, undefined);

  // A ping is joined to a ping, not to another protocol to the same address.
  const pings = facts({ flows: [flow({ id: 'flow:heqk:4:40', ts: T - 5, proto: 'ip', src_port: 0, dst_port: 0 }), flow({ id: 'flow:heqk:5:50', ts: T - 50, proto: 'icmp', src_port: 0, dst_port: 0 })] });
  const ping = joined(pass({ dst_port: 0, proto: 'icmp' }), pings);
  assert.equal(ping.row, 'flow:heqk:5:50');
  assert.match(ping.step!.why, /^A ping from the same device to the same address is in the connection table\./);
  assert.match(joined(pass({ dst_port: 0, proto: 'ip' }), pings).step!.why, /^A connection of the same protocol from the same device to the same address /);
  assert.equal(joined(pass({ dst_port: 0 }), pings).row, 'flow:heqk:4:40', 'not said: the closest in time, as before');

  // The list to choose from can be narrowed by protocol for a detection that names one.
  const list = facts({ detections: [pass({ id: 'det:heqk:8', proto: 'tcp', src_port: 51000 }), pass({ id: 'det:heqk:9' })] });
  assert.deepEqual(pickRows(list, new Map(), { proto: 'tcp' }, T).map((r) => r.id), ['det:heqk:8']);
  assert.deepEqual(pickRows(list, new Map(), {}, T).map((r) => r.proto), ['tcp', '']);

  // The same in the kernel source, so that a change there is noticed here.
  const k = (p: string) => readFileSync(new URL(`../../../kernel/${p}`, import.meta.url), 'utf8');
  const ev = k('kernel/src/events.rs'), pk = k('kernel/src/packet.rs'), mc = k('kernel/src/mcstate.rs'), nat = k('arch-aarch64/src/nat.rs');
  assert.ok(ev.includes('let sport = if (f >> 24) as u32 == src { (f >> 8) as u16 } else { 0 };'), 'the source port is written only for the sender of the frame');
  assert.match(ev, /pub fn set_ctx\(dst: u32, dport: u16\) \{[^}]*CTX_FLOW\.store\(0, Ordering::Relaxed\);/, 'a rule that names another destination says no connection');
  assert.ok(pk.includes('crate::events::set_flow(src, if m.has_l4_ports() { m.src_port } else { 0 }, m.ip_proto);'), 'protocol and port are those of the frame being classified');
  assert.match(mc, /if d\.proto != 0 \{\s*let _ = write!\(out, ",\\"proto\\":\\"\{\}\\"", proto_name\(d\.proto\)\);\s*\}\s*if d\.sport != 0 \{\s*let _ = write!\(out, ",\\"src_port\\":\{\}", d\.sport\);/, 'a missing key is not said');
  assert.ok(mc.includes('proto_name(f.proto),'), 'a detection and a connection row name the protocol with the same words');
  assert.ok(nat.includes('let dst = if e.dnat_to != [0; 4] { e.dnat_to } else { e.remotes[0] };') && nat.includes('if e.dport == 0 && proto != 1 {'), 'a row shows the first place its port sent to');
  // Two answers of the same change that the page read before their source could be: a cut list says so, and a rule whose
  // source is no address links none, so a detection that names no address still offers no linked evidence.
  assert.ok(mc.includes('\\"truncated\\":{},\\"nodes\\":[", 1 + nt + nr + nl, nt + nr + nl, cut);'), 'the answer for an address says whether a list was cut');
  assert.ok(mc.includes('if !rulecat::src_is_mac_hash(id) && !srcs[..n].contains(&d.src) {') && mc.includes('if d.rule_id != id || d.src == 0 {'), 'a rule whose source is no address names no address');
  assert.equal(docFromDetection(det({ src_ip: '', dst_ip: '', dst_port: 0 }), facts()).nodes.find((n) => n.id.startsWith('rule:'))!.graphId, undefined);
});
