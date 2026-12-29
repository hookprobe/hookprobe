// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet": the rules of store/journey.ts, the layout and the demo journeys. docs/design/follow-the-packet.md 3.3.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { advance, buildJourney, carry, docFromDetection, docFromFlow, fold, follow, isInside, keepFlows, passes, pickRows, start, type LiveFacts, type PathDoc, type PathEvent, type Play } from '../../src/store/journey.ts';
import { layout } from '../../src/store/journeyLayout.ts';
import { demos } from '../../src/store/journeyDemo.ts';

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
  assert.equal(by['let through'].evidence, 'inferred');
  assert.equal(by['handed out'].evidence, 'observed');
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

test('demos: the five endings', () => {
  assert.deepEqual(demos(T).map((d) => buildJourney(d.doc).end), ['answered', 'blocked', 'answered', 'sent', 'dropped']);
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
  assert.doesNotMatch(JSON.stringify(v6.nodes) + v6.source, /248\.1\.2\.3/);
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
