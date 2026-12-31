// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet": the rules of store/journey.ts, the layout and the demo journeys. docs/design/follow-the-packet.md 3.3.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { advance, buildJourney, carry, deviceName, docFromDetection, docFromFlow, findDetection, fold, follow, isInside, keepFlows, membersOf, moved, passes, pickRows, seenAt, stamp, start, wayOf, type LiveFacts, type PathDoc, type PathEvent, type Play } from '../../src/store/journey.ts';
import { layout } from '../../src/store/journeyLayout.ts';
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
