// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/graphExplain.ts: the route's answer read defensively, and its sentences.
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseUsers, userText, parseExplain, detSequence, sequencesToAsk, connectionText, nameText, othersText, STARTED_NOTE, ageS, minuteText, parseGraphClock, reachedFrom, nextPart, addressesText } from '../../src/store/graphExplain.ts';

const here = dirname(fileURLToPath(import.meta.url));
const rec = (o: object) => ({ hop: 'own', class: 'observed', confidence_permille: 950, from: 'a1', to: 'b2', port: 0, count: 1, last_s: 10, ...o });
// As os/kernel graphhost.rs::render_explain writes it.
const ANSWER = {
  det: 41, device: 3, address: '203.0.113.9', total: 5, others: 2,
  connections: [rec({ kind: 'tcp', port: 443, count: 12 }), rec({ kind: 'many_udp', count: 40 })],
  asked: [rec({ kind: 'asked', name: 'cdn.example.net' })],
  names: [
    rec({ hop: 'named_asked', kind: 'answered', class: 'inferred', name: 'cdn.example.net', asked: true }),
    rec({ hop: 'named', kind: 'answered', class: 'observed', name: 'example.net', asked: false }),
  ],
  served: 5, complete: true,
};

test('the words read are the words the route writes', () => {
  const rs = readFileSync(join(here, '../../../kernel/kernel/src/graphhost.rs'), 'utf8');
  for (const w of ['"tcp"', '"udp"', '"many_tcp"', '"many_udp"', '"observed"', '"inferred"', '\\"connections\\":[', '\\"names\\":[', '\\"others\\":', '\\"complete\\":', '\\"address\\":', '\\"asked\\":', '\\"name\\":', '\\"name_cut\\":true', '\\"note\\":', '\\"device\\":', '\\"edges\\":[', '\\"next\\":null', '\\"total\\":null', '"own"', '"named_asked"', '"named"', '"asked"', '"answered"']) {
    assert.ok(rs.includes(w), `graphhost.rs no longer writes ${w}`);
  }
  // the clock of `last_s`: the same counter, written by the feed into `GET /api/graph`
  const feed = readFileSync(join(here, '../../../kernel/kernel/src/graphfeed.rs'), 'utf8');
  assert.ok(feed.includes('\\"since_s\\":') && /fn now_s\(\) -> u32 \{\s*\(crate::clock::ticks\(\) \/ crate::clock::freq\(\)\.max\(1\)\) as u32/.test(feed), 'graphfeed.rs no longer writes since_s, or a record’s time is no longer the tick counter in seconds');
  assert.ok(/crate::clock::ticks\(\) \/ freq, f\.names/.test(feed), 'since_s is no longer that same counter');
});

test('an answer becomes connections, names and a count', () => {
  const h = parseExplain(ANSWER)!;
  assert.equal(h.address, '203.0.113.9');
  assert.deepEqual(h.connections, [{ proto: 'TCP', port: 443, count: 12, many: false, last: 10 }, { proto: 'UDP', port: 0, count: 40, many: true, last: 10 }]);
  assert.deepEqual(h.names, [{ name: 'cdn.example.net', inferred: true, asked: true, askedCount: 1, askedLast: 10 }, { name: 'example.net', inferred: false, asked: false, askedCount: null, askedLast: null }]);
  assert.equal(h.others, 2);
  assert.equal(h.device, 3);
  for (const device of [null, -1, 256, '3']) assert.equal(parseExplain({ ...ANSWER, device })!.device, null);
  assert.equal(h.complete, true);
});

test('a name seen both ways is the stronger one; a cut or odd name is left out', () => {
  const h = parseExplain({ ...ANSWER, names: [
    rec({ kind: 'answered', class: 'inferred', name: 'a.example', asked: false }),
    rec({ kind: 'answered', class: 'observed', name: 'a.example', asked: true }),
    rec({ kind: 'answered', class: 'observed', name: 'long.example', name_cut: true }),
    rec({ kind: 'answered', class: 'observed', name: '<img src=x>' }),
    rec({ kind: 'answered', class: 'declared', name: 'b.example' }),
    rec({ kind: 'answered', class: 'observed' }),
  ] })!;
  assert.deepEqual(h.names, [{ name: 'a.example', inferred: false, asked: true, askedCount: null, askedLast: null }], 'the device’s question is not in this answer, so its count and time stay unknown');
});

test('nothing held, no address, and junk', () => {
  const none = parseExplain({ det: 1, device: null, address: '198.51.100.1', total: 0, others: 0, connections: [], asked: [], names: [], served: 0, complete: true, note: 'no network history kept for this period' })!;
  assert.deepEqual([none.connections.length, none.names.length, none.note], [0, 0, 'no network history kept for this period']);
  for (const bad of [null, 7, {}, { address: null }, { address: 'not an address' }]) assert.equal(parseExplain(bad), null);
  const odd = parseExplain({ address: '10.0.0.1', total: null, others: null, connections: 'x', names: [{ kind: 'answered' }], complete: false })!;
  assert.deepEqual([odd.connections, odd.names, odd.others, odd.answered, odd.complete], [[], [], null, false, false], 'the graph server did not answer: not known, and not nothing');
  assert.deepEqual([none.answered, none.others], [true, 0]);
  assert.deepEqual([none.named, odd.named], [false, true], 'a source the device cannot name was not looked up');
});

test('which detections are asked about', () => {
  assert.equal(detSequence('det:heqk:41'), 41);
  for (const bad of ['det:heqk:', 'det:heqk:-1', 'det:other:4', 'inc:heqk:1.2.3.4', 'det:heqk:4x']) assert.equal(detSequence(bad), null);
  assert.deepEqual(sequencesToAsk(['det:heqk:7', 'det:heqk:8', 'x', 'det:heqk:9', 'det:heqk:9', 'det:heqk:10']), [10, 9, 8]);
  assert.deepEqual(sequencesToAsk(['det:heqk:20', 'det:heqk:19', 'det:heqk:18', 'det:heqk:17']), [20, 19, 18], 'the device lists the newest first');
  assert.deepEqual(sequencesToAsk([]), []);
});

test('the sentences', () => {
  assert.equal(connectionText({ proto: 'TCP', port: 443, count: 12, many: false, last: null }), 'TCP port 443, 12 times');
  assert.equal(connectionText({ proto: 'UDP', port: 0, count: 1, many: true, last: null }), 'UDP, many ports, once');
  assert.equal(connectionText({ proto: 'TCP', port: 443, count: 65534, many: false, last: null }), 'TCP port 443, 65534 times');
  assert.equal(connectionText({ proto: 'TCP', port: 443, count: 65535, many: false, last: null }), 'TCP port 443, 65535 times or more', 'the device stops counting there');
  assert.equal(connectionText({ proto: 'UDP', port: 0, count: 70000, many: true, last: null }), 'UDP, many ports, 65535 times or more', 'a larger number is not passed on as exact');
  assert.ok(!/connected/.test(STARTED_NOTE + othersText(0) + othersText(1) + othersText(4) + othersText(null)), 'a first packet is not called a connection made');
  assert.equal(nameText({ name: 'a', inferred: true, asked: true, askedCount: null, askedLast: null }), 'inferred from a DNS answer, not confirmed by the connection; this device asked for it');
  assert.equal(nameText({ name: 'a', inferred: false, asked: false, askedCount: null, askedLast: null }), 'named by the connection itself');
  assert.equal(connectionText({ proto: 'TCP', port: null, count: null, many: false, last: null }), 'TCP', 'what is not given is not said');
  assert.match(othersText(null), /not known/);
  assert.equal(othersText(0), 'No other device on this network started a connection to this address.');
  assert.equal(othersText(1), 'One other device on this network also started a connection to this address.');
  assert.equal(othersText(4), '4 other devices on this network also started a connection to this address.');
});

const part = (edges: object[], o: object = {}) => ({ device: 3, from: 0, edges, total: edges.length, served: edges.length, next: null, complete: true, ...o });

test('a walk becomes three lists of names', () => {
  const r = reachedFrom([
    part([rec({ kind: 'tcp', to: 'c1' }), rec({ kind: 'tcp', to: 'c1', port: 80 }), rec({ kind: 'many_udp', to: 'c2' }), rec({ kind: 'udp', to: 'c3' })], { next: 4 }),
    part([rec({ kind: 'asked', to: 'd1', name: 'b.example' }), rec({ kind: 'asked', to: 'd2', name: 'only.example' }), rec({ kind: 'asked', to: 'd9', name: 'long.example', name_cut: true }),
      rec({ hop: 'named_asked', kind: 'answered', class: 'inferred', to: 'c1', name: 'b.example' }),
      rec({ hop: 'named_asked', kind: 'answered', class: 'observed', to: 'c2', name: 'b.example' }),
      rec({ hop: 'named_asked', kind: 'answered', class: 'inferred', to: 'c2', name: 'a.example' }),
      rec({ hop: 'named', kind: 'answered', class: 'observed', to: 'c2', name: 'other.example' })]),
  ])!;
  assert.deepEqual(r.reached.map((n) => [n.name, n.inferred]), [['b.example', false], ['a.example', true]], 'the stronger way counts, and what is certain comes first');
  assert.deepEqual(r.notAsked.map((n) => n.name), ['other.example'], "a name is not called this device's because its address has it");
  assert.deepEqual(r.onlyAsked, ['only.example']);
  assert.deepEqual([r.addresses, r.unnamed, r.complete], [3, 1, true], 'two ports of one address are one address');
  assert.equal(addressesText(r), 'This device started connections to 3 addresses. For 1 of them no name is known.');
});

test('half a walk is not a whole one, and no answer is not an empty one', () => {
  const half = reachedFrom([part([rec({ kind: 'tcp', to: 'c1' })], { total: 900, next: 463 })])!;
  assert.deepEqual([half.complete, addressesText(half)], [false, 'This device started connections to at least one address.'], 'no word on names: they come last');
  const broken = part([], { total: null, complete: false });
  assert.equal(reachedFrom([broken]), null);
  assert.equal(reachedFrom([null]), null);
  assert.equal(reachedFrom([]), null);
  assert.equal(reachedFrom([part([rec({ kind: 'tcp', to: 'c1' })], { next: 1 }), broken])!.complete, false);
  assert.equal(addressesText(reachedFrom([part([])])!), 'No connection started by this device is held.');
  assert.equal(addressesText(reachedFrom([part([rec({ kind: 'tcp', to: 'c1' })])])!), 'This device started connections to one address. No name is known for it.');
  const odd = reachedFrom([part([rec({ kind: 'tcp', to: '<b>' }), rec({ kind: 'x', to: 'c1' }), rec({ kind: 'answered', class: 'declared', name: 'a.example' }), rec({ kind: 'asked', name: '<img>' })])])!;
  assert.deepEqual([odd.addresses, odd.reached, odd.notAsked, odd.onlyAsked], [0, [], [], []]);
});

test('the next part goes forward or the walk ends', () => {
  assert.equal(nextPart({ next: 463 }, 0), 463);
  for (const next of [null, 0, 463, 'x', undefined]) assert.equal(nextPart({ next }, 463), null);
});

test('when a connection was last started', () => {
  const answer = { det: 8, device: 3, address: '203.0.113.9', total: 1, others: 0, complete: true, names: [], connections: [{ kind: 'tcp', port: 443, count: 12, last_s: 4700 }, { kind: 'udp', port: 53, count: 1 }] };
  const h = parseExplain(answer)!;
  assert.deepEqual(h.connections.map((c) => c.last), [4700, null], 'the time is the device’s own count of seconds; one that is not given stays unknown');
  assert.equal(h.now, null, 'the answer carries no clock today');
  assert.equal(parseExplain({ ...answer, now_s: 5000 })!.now, 5000, 'a clock in the answer is taken (K8 part 6)');

  assert.equal(parseGraphClock({ feed: { since_s: 5000 } }), 5000);
  assert.deepEqual([parseGraphClock(null), parseGraphClock({}), parseGraphClock({ feed: {} }), parseGraphClock({ feed: { since_s: '5000' } }), parseGraphClock({ feed: { since_s: -1 } })], [null, null, null, null, null]);

  assert.equal(ageS(4700, 5000), 300);
  assert.equal(ageS(0, 0), 0);
  assert.deepEqual([ageS(null, 5000), ageS(4700, null)], [null, null], 'no record time or no clock: no age');
  assert.equal(ageS(4700, 12), null, 'a clock from after a restart is behind the record: no time is better than a wrong one');
  assert.equal(ageS(0, 7 * 86400 + 3000), 7 * 86400 + 3000, 'the oldest the graph can hold');
  assert.equal(ageS(0, 8 * 86400), null, 'older than the graph can hold: not an age');

  const day = new Date(2026, 11, 30, 19, 7, 12).getTime() / 1000;
  assert.equal(minuteText(day - 300, day), '19:02');
  assert.equal(minuteText(day - 2 * 86400, day), '28 Dec 19:07', 'another day carries its date');

  assert.equal(connectionText(h.connections[0], '19:02'), 'TCP port 443, 12 times, last at 19:02');
  assert.equal(connectionText(h.connections[1], '19:02'), 'UDP port 53, once, at 19:02');
  assert.equal(connectionText({ proto: 'TCP', port: null, count: null, many: false, last: 1 }, '19:02'), 'TCP, last at 19:02');
  assert.equal(connectionText(h.connections[0]), 'TCP port 443, 12 times', 'no time, nothing said about it');
});

test('when the device asked for a name', () => {
  const answer = { det: 8, device: 3, address: '203.0.113.9', total: 4, others: 0, complete: true, connections: [],
    asked: [rec({ kind: 'asked', name: 'cdn.example.net', count: 3, last_s: 4640 }), rec({ kind: 'asked', name: 'cdn.example.net', count: 9, last_s: 9 }), rec({ kind: 'asked', name: 'cut.example', name_cut: true, count: 5 }), rec({ kind: 'tcp', name: 'odd.example', count: 7 }), rec({ kind: 'asked', count: 2 })],
    names: [rec({ hop: 'named_asked', kind: 'answered', class: 'inferred', name: 'cdn.example.net', asked: true }), rec({ hop: 'named', kind: 'answered', class: 'observed', name: 'odd.example', asked: false }), rec({ hop: 'named_asked', kind: 'answered', class: 'inferred', name: 'other.example', asked: true })] };
  const [cdn, odd, other] = parseExplain(answer)!.names;
  assert.deepEqual([cdn.askedCount, cdn.askedLast], [3, 4640], 'the first record for a name is taken');
  assert.deepEqual([odd.askedCount, odd.askedLast], [null, null], 'a record of another kind is not a question');
  assert.deepEqual([other.askedCount, other.askedLast], [null, null], 'asked, says the device, but its question is not in the answer: no count is made up');

  const how = 'inferred from a DNS answer, not confirmed by the connection';
  // the graph holds a name as its registered domain, so a count is of questions for any name in it
  assert.equal(nameText(cdn), `${how}; this device asked for names in this domain 3 times`);
  assert.equal(nameText(cdn, '19:01'), `${how}; this device asked for names in this domain 3 times, last at 19:01`);
  assert.equal(nameText({ ...cdn, askedCount: 1 }, '19:01'), `${how}; this device asked for a name in this domain once, at 19:01`);
  assert.equal(nameText({ ...cdn, askedCount: 65535 }), `${how}; this device asked for names in this domain 65535 times or more`);
  const feed = readFileSync(join(here, '../../../kernel/kernel/src/graphfeed.rs'), 'utf8');
  assert.ok(feed.includes('one event per query. The name is its registered domain.'), 'graphfeed.rs no longer says that a question is counted per query, under the registered domain');
  assert.equal(nameText(other, '19:01'), `${how}; this device asked for it, last at 19:01`, 'a time without a count');
  assert.equal(nameText({ ...cdn, asked: false }, '19:01'), how, 'a name the device did not ask for says nothing about asking');
});

test('nobody looked: today’s answer and the announced one read the same', () => {
  const today = { det: 6, device: null, address: '198.51.100.1', total: 0, others: 0, connections: [], asked: [], names: [], served: 0, complete: true, note: 'no network history kept for this period' };
  const announced = { ...today, others: null, note: 'this detection names no device of this network' };   // K8 part 5, as the kernel side described it
  const bare = { ...announced, total: null, complete: false };
  for (const a of [today, announced, bare]) {
    const h = parseExplain(a)!;
    assert.deepEqual([h.named, h.answered], [false, true], 'no device named: nothing was looked up, and that is not “the graph did not answer”');
  }
  assert.equal(parseExplain(announced)!.others, null, 'then no number of other devices is told');
  assert.equal(parseExplain({ ...bare, device: 3 })!.answered, false, 'a device that is named and no numbers: the graph server did not answer');
});

test('which devices used an address', () => {
  const u = (device: number, how: string[], last_s: number, count = 1, mac: string | null = `02:00:00:00:00:0${device}`) => ({ device, mac, how, first_h: 0, last_s, count });
  const answer = { now_s: 100, users: [u(1, ['tcp'], 50, 12), u(2, ['tcp', 'udp'], 60)], users_total: 2,
    names: [{ id: 'a', class: 'inferred', last_s: 60, name: 'cdn.example.net', users: [u(3, ['asked'], 55, 2, null)], users_total: 1 }], names_total: 1, complete: true };
  const a = parseUsers(answer)!;
  assert.deepEqual(a.connected.map((x) => [x.device, x.how, x.count]), [[2, 'TCP and UDP', 1], [1, 'TCP', 12]], 'the newest first');
  assert.deepEqual([a.names[0].name, a.names[0].inferred, a.names[0].users[0].mac, a.complete, a.now], ['cdn.example.net', true, null, true, 100]);
  assert.equal(userText(a.connected[1], '19:02'), 'TCP, 12 times, last at 19:02');
  assert.equal(userText(a.names[0].users[0], '19:02'), '2 times, last at 19:02');
  assert.equal(userText({ ...a.names[0].users[0], count: null }, '19:02'), 'last at 19:02');

  const complete = (x: object) => parseUsers({ ...answer, ...x })!.complete;
  assert.equal(parseUsers({ ...answer, users: [], users_total: null }), null, 'the graph did not say who connected: that is not “nobody”');
  assert.equal(parseUsers({ error: 'x' }), null);
  assert.equal(complete({ complete: false }), false);
  assert.equal(complete({ users_total: 3 }), false, 'a list shorter than its own total');
  assert.equal(complete({ users: [u(1, ['tcp'], 1), u(2, ['new'], 1)] }), false, 'a way this page does not know');
  assert.equal(complete({ names: [{ ...answer.names[0], name: '<b>' }] }), false, 'a name that cannot be shown');
  assert.equal(complete({ names: [{ ...answer.names[0], users_total: null }] }), false);
  assert.equal(parseUsers({ ...answer, users: [u(1, ['tcp'], 1, 1, '<img src=x>')], users_total: 1 })!.connected[0].mac, null);
});

test('a device that is named and has no number in the graph is named all the same', () => {
  const base = { det: 7, now_s: 900, address: '203.0.113.9', connections: [], asked: [], names: [], served: 0, complete: true };
  // Named, and the graph holds nothing about it: the device's own sentence is shown, not "cannot tell which device".
  const held = parseExplain({ ...base, device: null, mac: '02:00:00:00:00:51', total: 0, others: null, note: 'no network history kept for this period' })!;
  assert.equal(held.named, true);
  assert.equal(held.answered, true);
  assert.equal(held.others, null);
  assert.equal(held.note, 'no network history kept for this period');
  // Not named: nobody looked.
  const unknown = parseExplain({ ...base, device: null, mac: null, total: 0, others: null, note: 'this detection names no device of this network' })!;
  assert.equal(unknown.named, false);
  assert.equal(unknown.answered, true);
  // An answer without the key is read by the number, as before.
  assert.equal(parseExplain({ ...base, device: null, total: 0, others: 0 })!.named, false);
  assert.equal(parseExplain({ ...base, device: 3, total: 0, others: 0 })!.named, true);
  // Named, and the graph server did not answer.
  assert.equal(parseExplain({ ...base, device: 3, mac: '02:00:00:00:00:51', total: null, others: null, complete: false })!.answered, false);
  // The same in the kernel source.
  const host = readFileSync(new URL('../../../kernel/kernel/src/graphhost.rs', import.meta.url), 'utf8');
  assert.ok(host.includes('let slot = mac.and_then(crate::graphfeed::slot_of);'), 'the number is looked up from the hardware address');
  assert.ok(host.includes('None => write!(w, ",\\"mac\\":null"),'), 'no hardware address is written as null');
  assert.ok(host.includes('Some(_) if slot.is_none() || dst == 0 => write!(w, ",\\"total\\":0,\\"others\\":null"),'), 'nobody looked: no count of others');
  assert.ok(host.includes('"this detection names no device of this network"'));
  // The clock of `last_s`, which the card takes from this answer since the ninth pass.
  assert.ok(host.includes('let _ = write!(w, "{{\\"det\\":{},\\"now_s\\":{},\\"device\\":", seq, crate::graphfeed::now_s());'));
});
