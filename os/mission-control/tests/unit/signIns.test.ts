// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/signIns.ts: the route's answer read defensively, and its sentences.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { actText, movedText, parseSignIns, placeText, refusalText, signInsPath } from '../../src/store/signIns.ts';

// The format agreed with the kernel session on hookprobe/hookprobe#2664, 2026-12-29.
const S = { session: '1a2b3c4d', user: 'owner', at: 1767000000, clock: true, ended: false,
  from: [{ address: '192.168.1.20', device: 'Kitchen tablet', local: true, first: 1767000000, last: 1767000600 }],
  did: [{ action: 'isolate', target: '192.168.1.31', result: 'done', count: 1, last: 1767000500 }] };
const one = (o: object) => parseSignIns({ sessions: [{ ...S, ...o }], refused: [], complete: true })!.sessions[0];

test('the agreed answer is read', () => {
  const v = parseSignIns({ sessions: [S], refused: [{ address: '192.168.1.44', device: null, count: 12, first: 1, last: 1766999300, clock: true }], detections: ['det:heqk:4711', 'x'], complete: true })!;
  assert.equal(v.sessions[0].user, 'Owner');
  assert.equal(placeText(v.sessions[0].from[0]), 'Kitchen tablet (192.168.1.20)');
  assert.equal(actText(v.sessions[0].did[0]), 'Isolated 192.168.1.31');
  assert.equal(refusalText(v.refused[0]), '12 refused sign-ins from 192.168.1.44');
  assert.deepEqual([v.detections, v.complete, v.refused[0].last], [1, true, 1766999300]);
});

test('what is missing is not guessed', () => {
  assert.equal(parseSignIns({}), null);
  assert.equal(parseSignIns(null), null);
  assert.equal(parseSignIns({ sessions: [{ ...S, session: '<b>' }] })!.sessions.length, 0);
  assert.equal(parseSignIns({ sessions: [] })!.complete, false);
  const s = one({ clock: false, user: 'root', from: [{ address: null, device: null, local: true }], did: [{ action: 'constructor', target: null, result: 'done' }, { action: 'block', target: '999.1.1.1', result: 'done' }, { action: 'block', target: '10.0.0.1', result: 'maybe' }] });
  assert.deepEqual([s.at, s.user, placeText(s.from[0])], [0, 'Unknown user', 'a place this device no longer knows']);
  assert.deepEqual(s.did.map(actText), ['Another action', 'Blocked something no longer known']);
  assert.equal(one({ user: 'user-3' }).user, 'User 3');
});

test('the other sentences', () => {
  const s = one({ from: [...S.from, { address: '198.51.100.7', device: null, local: false, last: 5 }], did: [{ action: 'acknowledge', target: 'inc:heqk:10.0.0.7', result: 'done', count: 2 }, { action: 'rule', target: null, result: 'refused', count: 1 }, { action: 'isolate', target: '10.0.0.9', result: 'no_right', count: 1 }] });
  assert.equal(placeText(s.from[1]), '198.51.100.7, outside this network');
  assert.deepEqual(s.did.map(actText), ['Acknowledged the incident of 10.0.0.7, 2 times', 'Refused: changed a rule', 'Refused: isolated 10.0.0.9']);
  assert.match(movedText(s), /^Used from 2 places\./);
  assert.equal(movedText(one({})), '');
  assert.equal(refusalText({ address: '', device: '', count: 1, last: 0 }), 'One refused sign-in from a place this device no longer knows');
});

test('only a real address reaches the route', () => {
  assert.equal(signInsPath('10.0.0.7'), '/api/graph/access?device=10.0.0.7');
  for (const a of ['', '10.0.0.7&x=1', '10.0.0.256', '../x']) assert.equal(signInsPath(a), '/api/graph/access');
});
