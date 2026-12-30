// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/graphExplain.ts: the route's answer read defensively, and its sentences.
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseExplain, detSequence, sequencesToAsk, connectionText, nameText, othersText, STARTED_NOTE, reachedFrom, nextPart, addressesText } from '../../src/store/graphExplain.ts';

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
});

test('an answer becomes connections, names and a count', () => {
  const h = parseExplain(ANSWER)!;
  assert.equal(h.address, '203.0.113.9');
  assert.deepEqual(h.connections, [{ proto: 'TCP', port: 443, count: 12, many: false }, { proto: 'UDP', port: 0, count: 40, many: true }]);
  assert.deepEqual(h.names, [{ name: 'cdn.example.net', inferred: true, asked: true }, { name: 'example.net', inferred: false, asked: false }]);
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
  assert.deepEqual(h.names, [{ name: 'a.example', inferred: false, asked: true }]);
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
  assert.equal(connectionText({ proto: 'TCP', port: 443, count: 12, many: false }), 'TCP port 443, 12 times');
  assert.equal(connectionText({ proto: 'UDP', port: 0, count: 1, many: true }), 'UDP, many ports, once');
  assert.equal(connectionText({ proto: 'TCP', port: 443, count: 65534, many: false }), 'TCP port 443, 65534 times');
  assert.equal(connectionText({ proto: 'TCP', port: 443, count: 65535, many: false }), 'TCP port 443, 65535 times or more', 'the device stops counting there');
  assert.equal(connectionText({ proto: 'UDP', port: 0, count: 70000, many: true }), 'UDP, many ports, 65535 times or more', 'a larger number is not passed on as exact');
  assert.ok(!/connected/.test(STARTED_NOTE + othersText(0) + othersText(1) + othersText(4) + othersText(null)), 'a first packet is not called a connection made');
  assert.equal(nameText({ name: 'a', inferred: true, asked: true }), 'inferred from a DNS answer, not confirmed by the connection; this device asked for it');
  assert.equal(nameText({ name: 'a', inferred: false, asked: false }), 'named by the connection itself');
  assert.equal(connectionText({ proto: 'TCP', port: null, count: null, many: false }), 'TCP', 'what is not given is not said');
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
