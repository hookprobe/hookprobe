// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// What may be sent as the database of accounts. The device decides; these checks say early what it would refuse.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkDatabase, databaseReady, type DatabaseForm } from '../../src/store/databaseForm.ts';

const cert = (n = 900) => `-----BEGIN CERTIFICATE-----\n${Buffer.alloc(n, 7).toString('base64').replace(/(.{64})/g, '$1\n')}\n-----END CERTIFICATE-----\n`;
const GOOD: DatabaseForm = { address: '10.0.0.5:3306', name: 'Accounts server/eu@1', user: 'connector', password: 'twelve chars', authority: cert() };
const wrong = (k: keyof DatabaseForm, v: string) => checkDatabase({ ...GOOD, [k]: v })[k];

test('a full form is ready, and each empty field keeps it from being sent without calling it wrong', () => {
  assert.deepEqual(checkDatabase(GOOD), {});
  assert.equal(databaseReady(GOOD), true);
  for (const k of Object.keys(GOOD) as (keyof DatabaseForm)[]) { assert.equal(wrong(k, ''), undefined); assert.equal(databaseReady({ ...GOOD, [k]: '' }), false, k); }
});
test('the address is a number and a port', () => {
  for (const a of ['0.0.0.0:1', '255.255.255.255:65535']) assert.equal(wrong('address', a), undefined, a);
  for (const a of ['db.example:3306', '10.0.0.5', '10.0.0.256:3306', '10.0.0.5:0', '10.0.0.5:65536', '10.0.0.5:3306 ', '[::1]:3306', '10.0.0:3306']) assert.ok(wrong('address', a), a);
});
test('name, user and password keep to their letters and lengths', () => {
  assert.equal(wrong('name', 'a'.repeat(64)), undefined); assert.ok(wrong('name', 'a'.repeat(65))); assert.ok(wrong('name', 'a"b')); assert.ok(wrong('name', 'ä'));
  assert.equal(wrong('user', 'a'.repeat(32)), undefined); assert.ok(wrong('user', 'a'.repeat(33))); assert.ok(wrong('user', 'a b'));
  assert.equal(wrong('password', 'x'.repeat(128)), undefined); assert.ok(wrong('password', 'x'.repeat(11))); assert.ok(wrong('password', 'x'.repeat(129)));
  // counted as the device does, in bytes: a letter that is not English has two or more
  assert.equal(wrong('password', 'é'.repeat(64)), undefined); assert.ok(wrong('password', 'é'.repeat(65))); assert.equal(wrong('password', 'é'.repeat(6)), undefined);
});
test('one certificate, and never a private key', () => {
  assert.equal(wrong('authority', `written above it\n${cert()}`), undefined);
  assert.equal(wrong('authority', cert(1600)), undefined); assert.match(wrong('authority', cert(1610))!, /larger/);
  assert.match(wrong('authority', cert() + cert())!, /several/); assert.match(wrong('authority', 'MIIB')!, /BEGIN/);
  assert.match(wrong('authority', `${cert()}-----BEGIN ${'PRIVATE'} KEY-----`)!, /private key/);
});
