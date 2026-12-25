// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/ownerLabel.ts: the closed lists equal the device's (os/kernel graphlabel.rs,
// neuro_core::labeltab), and a label off the lists is never shown.
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { VERDICTS, REASONS, parseLabel, reasonsFor, labelText } from '../../src/store/ownerLabel.ts';

const here = dirname(fileURLToPath(import.meta.url));

test('the words sent are the words the device route accepts', () => {
  const rs = readFileSync(join(here, '../../../kernel/kernel/src/graphlabel.rs'), 'utf8');
  const arm = (name: string) => [...rs.matchAll(new RegExp(`"([a-z_]+)" => lt::${name}_[A-Z_]+,`, 'g'))].map((m) => m[1]);
  assert.deepEqual(VERDICTS.map(([k]) => k), arm('V'));
  assert.deepEqual(REASONS.map(([k]) => k), arm('R'));
});

test('a stored label is read; one off the lists is not shown', () => {
  assert.deepEqual(parseLabel({ verdict: 'wrong', reason: 'own_device', at: 1795000000.7 }), { verdict: 'wrong', reason: 'own_device', at: 1795000000 });
  assert.deepEqual(parseLabel({ verdict: 'right', reason: 'real_attack' }), { verdict: 'right', reason: 'real_attack', at: 0 });
  assert.equal(parseLabel({ verdict: 'right', reason: 'real_attack', at: -5 })!.at, 0);
  assert.equal(parseLabel({ verdict: 'right', reason: 'real_attack', at: 2280, clock: false })!.at, 0); // seconds since start: not a time of day
  assert.equal(parseLabel({ verdict: 'right', reason: 'real_attack', at: 1795000000, clock: true })!.at, 1795000000);
  for (const bad of [null, undefined, 'wrong', 7, {}, { verdict: 'maybe', reason: 'other' }, { verdict: 'wrong', reason: '<b>x</b>' }, { verdict: 'wrong' }]) {
    assert.equal(parseLabel(bad), null);
  }
});

test('the reasons offered fit the verdict and are all on the list', () => {
  const all = REASONS.map(([k]) => k);
  for (const [v] of VERDICTS) for (const r of reasonsFor(v)) assert.ok(all.includes(r));
  assert.ok(!reasonsFor('wrong').includes('real_attack'));
  assert.ok(!reasonsFor('right').includes('own_device'));
  assert.deepEqual(reasonsFor('unsure'), ['other']);
});

test('one plain line for a stored label', () => {
  assert.equal(labelText({ verdict: 'wrong', reason: 'own_device', at: 0 }), 'You marked this as a false alarm: it is my own device.');
  assert.equal(labelText({ verdict: 'unsure', reason: 'other', at: 0 }), 'You marked this: not sure.');
});
