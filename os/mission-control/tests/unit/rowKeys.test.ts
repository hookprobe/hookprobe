// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/rowKeys.ts: the keys under which a list that is read again keeps its rows.
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { byKey, sameJson } from '../../src/store/rowKeys.ts';

const row = (id: string, text = '') => ({ id, text });
const keys = (ids: string[]) => [...byKey(ids.map((id) => row(id)), (r) => r.id).keys()];

test('each row is kept under its id, in the order of the list', () => {
  const rows = [row('det:heqk:3'), row('det:heqk:2'), row('det:heqk:1')];
  const m = byKey(rows, (r) => r.id);
  assert.deepEqual([...m.keys()], ['det:heqk:3', 'det:heqk:2', 'det:heqk:1']);
  assert.equal(m.get('det:heqk:2'), rows[1]);
});

test('rows that share an id each get a key, and none is lost', () => {
  assert.deepEqual(keys(['a', 'a', 'a']), ['a', 'a#1', 'a#2']);
  // an id that looks like a key already given: still four rows under four keys
  const k = keys(['a', 'a', 'a#1', 'a']);
  assert.equal(new Set(k).size, 4);
  assert.deepEqual(k.slice(0, 2), ['a', 'a#1']);
});

test('the next reading gives the same rows the same keys, and a new row on top moves none', () => {
  const before = keys(['d-9-x', 'd-9-x', 'f-1']);
  assert.deepEqual(keys(['d-9-x', 'd-9-x', 'f-1']), before);
  assert.deepEqual(keys(['new', 'd-9-x', 'd-9-x', 'f-1']).slice(1), before);
});

test('the key holds the row of the newest reading', () => {
  const m = byKey([row('a', 'second reading')], (r) => r.id);
  assert.equal(m.get('a')?.text, 'second reading');
});

test('sameJson: a label written anew is the same label, a changed one is not, and none is none', () => {
  const label = () => ({ verdict: 'wrong', reason: 'own_device', at: 1795000300, clock: true });
  assert.equal(sameJson(label(), label()), true);
  assert.equal(sameJson(label(), { ...label(), reason: 'test_traffic' }), false);
  assert.equal(sameJson(undefined, undefined), true);
  assert.equal(sameJson(undefined, label()), false);
});
