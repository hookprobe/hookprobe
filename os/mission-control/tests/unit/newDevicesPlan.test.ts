// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/newDevicesPlan.ts: who is ticked at first, and what the plan says. The rows have the shape
// that os/kernel/kernel/src/ownerapi.rs `render_new_dev` writes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { APPROVE_MAX, approveField, firstTicks, planLines, planWarnings, refusedBecause, restartText, type KnownDevice, type NewDevicesAnswer } from '../../src/store/newDevicesPlan.ts';

const dev = (k: number, more: Partial<KnownDevice> = {}): KnownDevice => ({ mac: `02:00:00:00:00:0${k}`, ip: `10.66.0.${k}`, active: true, private_mac: false, policy: 'full', policy_basis: 'default', isolated: false, state: 'new', approve: false, asker: false, ...more });
const answer = (before: NewDevicesAnswer['before'], after: NewDevicesAnswer['after'], devices: KnownDevice[]): NewDevicesAnswer => ({ ok: true, dry_run: true, before, after, approvals: 0, would_refuse: null, devices });
const text = (a: NewDevicesAnswer) => planLines(a, (d) => d.ip).map((l) => `${l.kind} ${l.text}`);
const listed = dev(5, { state: 'listed', policy: 'lan_only', policy_basis: 'signed' });

test('who is ticked at first', () => {
  const home = [dev(1, { asker: true }), dev(2), dev(3, { state: 'held', isolated: true }), listed];
  assert.deepEqual([...firstTicks(answer('full', 'internet_only', home))], ['02:00:00:00:00:01', '02:00:00:00:00:02']);
  // restricted already: those listed as new are the ones that wait
  assert.deepEqual([...firstTicks(answer('internet_only', 'quarantine', [dev(2, { policy: 'internet_only', policy_basis: 'new_device' })]))], []);
  assert.deepEqual([...firstTicks({ ...answer('full', 'quarantine', []), devices: undefined })], []);
});

test('the plan names every device that the setting touches', () => {
  assert.deepEqual(text(answer('full', 'internet_only', [dev(1, { approve: true }), dev(2), dev(3, { state: 'held', isolated: true }), listed])), [
    'changed New devices: full access → internet only',
    'added Approved, with full access: 10.66.0.1',
    'changed 10.66.0.2: full access → internet only',
    'changed 10.66.0.3: isolated now, then internet only',
    'unchanged One device that has a zone of its own',
  ]);
  // back to full access: those that wait get in, also from Quarantine
  assert.deepEqual(text(answer('quarantine', 'full', [dev(2, { state: 'held', policy: 'quarantine', policy_basis: 'new_device' }), listed, { ...listed }])), [
    'changed New devices: Quarantine → full access',
    'changed 10.66.0.2: Quarantine → full access',
    'unchanged 2 devices that have a zone of their own',
  ]);
  // a device that the owner has put into Quarantine is not touched
  assert.deepEqual(text(answer('quarantine', 'internet_only', [dev(4, { state: 'held', policy: 'quarantine', policy_basis: 'owner_rule' })])).slice(1), ['unchanged One device that has a zone of its own']);
  // an approval that the device would not take is never shown as one
  assert.deepEqual(text(answer('full', 'quarantine', [dev(3, { state: 'held', isolated: true, approve: true })])).slice(1), ['changed 10.66.0.3: isolated now, then Quarantine']);
});

test('the warnings', () => {
  assert.equal(planWarnings(answer('quarantine', 'full', [])).length, 1);
  assert.equal(planWarnings(answer('full', 'quarantine', [dev(1, { approve: true }), dev(2, { private_mac: true })])).length, 2, 'only an approved private address is named');
  assert.match(planWarnings(answer('full', 'quarantine', [dev(1, { approve: true, private_mac: true })]))[1], /^One device that you approve uses a private address/);
  assert.match(planWarnings(answer('full', 'quarantine', [dev(1, { approve: true, private_mac: true }), dev(2, { approve: true, private_mac: true })]))[1], /^2 devices that you approve/);
});

test('a restart: kept, lost, or not known', () => {
  assert.match(restartText(true), /across restarts/);
  assert.match(restartText(false), /every new device gets full access again/);
  assert.equal(restartText(null), '');
});

test('the request fits the device, and its refusals are said in words', () => {
  assert.equal(approveField(['02:00:00:00:00:01', 'aa:bb:cc:dd:ee:ff']), '020000000001 aabbccddeeff');
  const most = new URLSearchParams({ value: 'internet_only', approve: approveField(Array.from({ length: APPROVE_MAX }, () => 'aa:bb:cc:dd:ee:ff')), reason: 'r'.repeat(150), permanent: 'true', owner_key: 'k'.repeat(64), seq: '4294967295' });
  assert.ok(most.toString().length <= 1024, String(most.toString().length));
  assert.match(refusedBecause('lockout: approve the device you are using, or use the management path'), /lock you out/);
  assert.match(refusedBecause('too many rules: the approvals'), /no room/);
  assert.equal(refusedBecause('something new'), 'The device would refuse this: something new');
});
