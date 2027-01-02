// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/outgoing.ts: the route's answer read defensively, and its sentences.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { expectedText, oddText, parseOutgoing, setByText, summary } from '../../src/store/outgoing.ts';

// The format of ADR 0089 A8.7. Addresses from the ranges for documentation.
const T = 1767000000;
const TIME = { address: '198.51.100.1', protocol: 'udp', port: 123, purpose: 'time', expected: true, count: 24, first: T, last: T + 9, clock: true, session: null, source: null };
const HOOK = { ...TIME, address: '203.0.113.7', protocol: 'tcp', port: 443, purpose: 'alert', count: 1, session: '1a2b3c4d', source: '192.0.2.9' };
const ODD = { ...TIME, address: '203.0.113.66', protocol: 'tcp', port: 4444, purpose: null, expected: false, count: 1200 };
const view = (records: unknown[], o: object = {}) => parseOutgoing({ records, since: T, clock: true, complete: true, ...o })!;

test('the agreed answer is read', () => {
  const v = view([ODD, TIME, HOOK]);
  assert.deepEqual([v.odd.length, v.expected.length, v.since, v.complete], [1, 2, T, true]);
  assert.equal(oddText(v.odd[0]), 'Tried 203.0.113.66, port 4444, 1,200 times');
  assert.deepEqual(v.expected.map(expectedText), ['The time: 198.51.100.1, port 123 (UDP), 24 times', 'Your alert hook: 203.0.113.7, port 443, once']);
  assert.deepEqual(v.expected.map(setByText), ['', 'Set in session 1a2b3c4d, signed in from 192.0.2.9']);
  assert.equal(setByText({ ...v.expected[1], source: '' }), 'Set in session 1a2b3c4d, from a place that is no longer known');
});

test('"only what is allowed" is said for a complete answer alone', () => {
  assert.equal(summary(view([TIME])), 'Only places that are allowed.');
  assert.equal(summary(view([])), 'It has not tried to connect to anything yet.');
  assert.equal(summary(view([ODD, TIME])), 'One place that nothing on this server had allowed.');
  assert.equal(summary(view([ODD, ODD], { complete: false })), '2 places that nothing on this server had allowed.');
  const unsure = 'This list is not complete, so nobody can say that everything was allowed.';
  assert.equal(summary(view([TIME], { complete: false })), unsure);
  assert.equal(summary(view([TIME], { complete: 'yes' })), unsure);
  // a record that cannot be read
  for (const bad of [null, 7, {}, { ...ODD, count: 0 }, { ...ODD, protocol: '<b>' }, { ...ODD, port: 70_000 }, { ...ODD, expected: 'no' }]) {
    assert.equal(summary(view([TIME, bad])), unsure, JSON.stringify(bad));
  }
});

test('an unknown reason is not taken for a permission', () => {
  for (const purpose of ['constructor', 'backdoor', null]) {
    const v = view([{ ...HOOK, purpose }]);
    assert.deepEqual([v.odd.length, v.expected.length, v.odd[0].session], [1, 0, '']);
  }
});

test('the other places', () => {
  const t = (o: object) => oddText(view([{ ...ODD, count: 1, ...o }]).odd[0]);
  assert.equal(t({ port: null }), 'Tried 203.0.113.66, several ports, once');
  assert.equal(t({ protocol: 'icmp', port: null }), 'Tried 203.0.113.66, with a ping, once');
  assert.equal(t({ protocol: 'ip-47', port: null }), 'Tried 203.0.113.66, by another kind of connection (IP protocol 47), once');
  assert.equal(t({ protocol: 'unread', address: null, port: null }), 'Sent something that could not be read, once');
  assert.equal(t({ address: null }), 'Tried an address that is no longer known, port 4444, once');
  assert.equal(t({ address: '2001:db8::9' }), 'Tried 2001:db8::9, port 4444, once');
  assert.equal(t({ address: 'evil:<img>' }), 'Tried an address that is no longer known, port 4444, once');
});

test('without a clock there is no time', () => {
  const v = view([{ ...ODD, clock: false }], { clock: false });
  assert.deepEqual([v.odd[0].first, v.odd[0].last, v.since], [0, 0, 0]);
  assert.equal(parseOutgoing({}), null);
  assert.equal(parseOutgoing(null), null);
});

// Written by the kernel's half of the graph (`neuro_core::outfeed`, its test `the_answer_is_the_one_that_the_page_reads`).
test('the answer that the library writes is read whole', () => {
  const v = parseOutgoing(JSON.parse(readFileSync(new URL('../../../neuro/neuro-core/tests/outgoing.json', import.meta.url), 'utf8')))!;
  assert.deepEqual([v.complete, v.since], [true, T + 1]);
  assert.deepEqual(v.odd.map(oddText), ['Tried 203.0.113.66, port 4444, 2 times', ...[1, 2, 3, 4].map((p) => `Tried 203.0.113.67, port ${p}, once`),
    'Tried 203.0.113.67, several ports, once', 'Tried 203.0.113.68, by another kind of connection (IP protocol 47), once', 'Sent something that could not be read, once']);
  assert.deepEqual(v.expected.map(expectedText), ['The time: 198.51.100.1, port 123 (UDP), once', 'Your alert hook: 203.0.113.7, port 443, once']);
  assert.equal(setByText(v.expected[1]), 'Set in session 1a2b3c4d, signed in from 192.0.2.9');
});

test('a setting without a session is not taken for a part of heqk', () => {
  const r = (purpose: string, session: string | null) => ({ address: '10.0.0.5', protocol: 'tcp', port: 3306, purpose, expected: true, count: 1, first: T, last: T, clock: true, session, source: null });
  const v = parseOutgoing({ since: T, clock: true, complete: true, records: [r('program', null), r('program', '1a2b3c4d'), r('time', null)] })!;
  assert.equal(expectedText(v.expected[0]), 'An installed program: 10.0.0.5, port 3306, once');
  assert.deepEqual(v.expected.map(setByText), ['Who set it is not known, for example because the server has restarted since', 'Set in session 1a2b3c4d, from a place that is no longer known', '']);
});

// The kernel's own answer (feature `srvgraph`), not one made for this test: an emulated cloud machine, 2027-01-02, pull request 3582 at 1d014b4b5,
// `cert-gate.sh` with SITE=1 SRVGRAPH=1. 224 visitors before, an alert to the owner's hook, and one connection that nothing allowed.
test('what heqk itself answers is read whole', () => {
  const v = parseOutgoing(JSON.parse(readFileSync(new URL('./fixtures/outgoing-heqk.json', import.meta.url), 'utf8')))!;
  assert.equal(v.complete, true);
  assert.equal(summary(v), 'One place that nothing on this server had allowed.');
  assert.deepEqual(v.odd.map(oddText), ['Tried 10.0.2.2, port 9, once']);
  assert.deepEqual(v.expected.map(expectedText), [
    'Its own address: 255.255.255.255, port 67 (UDP), 2 times', 'The time: 10.0.2.2, port 123 (UDP), 2 times', 'The time: 162.159.200.1, port 123 (UDP), 2 times',
    'The time: 162.159.200.123, port 123 (UDP), 2 times', 'Your alert hook: 10.0.2.2, port 40141, once',
  ]);
  assert.equal(setByText(v.expected[4]), 'Set in session 5c7a423a, signed in from 10.0.2.2');
  assert.ok([...v.odd, ...v.expected].every((t) => t.first >= v.since && t.last >= t.first));
});
