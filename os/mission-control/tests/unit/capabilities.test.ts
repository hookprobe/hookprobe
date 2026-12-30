// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/capabilities.ts: granted, denied with a reason, or unknown. The module keeps its
// state between calls, so these tests depend on their order.
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildGrantsOf, cap, capAll, capList, capsSource, setBuildGrants, setDeviceCapabilities } from '../../src/store/capabilities.ts';

const NOTE = ' (Based on sample capabilities; this device has not reported its own yet.)';
const MULTI_WAN = 'Needs a second WAN port.';
const GRANTED = { state: 'granted', reason: '' };

test('before the device answers, the source is the sample and a denial says so', () => {
  assert.equal(capsSource(), 'sample');
  assert.equal(capList().source, 'sample');
  assert.deepEqual(cap('ids'), GRANTED);
  assert.deepEqual(cap('multi_wan'), { state: 'denied', reason: MULTI_WAN + NOTE });
});

test('after the device answers, the source is the device and the sample note is gone', () => {
  setDeviceCapabilities(['wan', 'dns'], { wifi7: 'Example reason from the device.' });
  assert.equal(capsSource(), 'device');
  assert.deepEqual(cap('wan'), GRANTED);
  assert.deepEqual(cap('multi_wan'), { state: 'denied', reason: MULTI_WAN });
  assert.deepEqual(capList(), { granted: ['dns', 'wan'], denied: [['wifi7', 'Example reason from the device.']], source: 'device' });
});

test("the device's own reason is used instead of the default one", () => {
  assert.deepEqual(cap('wifi7'), { state: 'denied', reason: 'Example reason from the device.' });
});

test('an id with no grant, denial or default reason is unknown', () => {
  assert.deepEqual(cap('example_capability'), { state: 'unknown', reason: '' });
});

test('an answer that names only grants keeps the reasons, except for what is granted now', () => {
  setDeviceCapabilities(['wan'], { wifi7: 'No Wi-Fi 7 radio.', guest_ssid: 'One network only.' });
  setDeviceCapabilities(['wan', 'wifi7']);
  assert.deepEqual(capList(), { granted: ['wan', 'wifi7'], denied: [['guest_ssid', 'One network only.']], source: 'device' });
  assert.deepEqual(cap('guest_ssid'), { state: 'denied', reason: 'One network only.' });
});

test('an empty granted list is a real answer', () => {
  setDeviceCapabilities([], {});
  assert.equal(capsSource(), 'device');
  assert.deepEqual(capList(), { granted: [], denied: [], source: 'device' });
  assert.deepEqual(cap('ids'), { state: 'denied', reason: 'The network sensor is not granted on this device.' });
});

test('a build grant survives a later device answer', () => {
  setBuildGrants(['graph_labels']);
  assert.deepEqual(cap('graph_labels'), GRANTED);
  setDeviceCapabilities(['wan']);
  assert.deepEqual(cap('graph_labels'), GRANTED);
});

test('buildGrantsOf keeps only the keys whose value is exactly true', () => {
  const doc = { graph_labels: true, off: false, one: 1, word: 'true', granted: ['wan'], denied: {}, other: true };
  assert.deepEqual(buildGrantsOf(doc), ['graph_labels', 'other']);
  assert.deepEqual(buildGrantsOf(null), []);
});

test('capAll returns the first answer that is not granted, and granted when all are', () => {
  assert.deepEqual(capAll(['wan', 'multi_wan', 'example_capability']), { state: 'denied', reason: MULTI_WAN });
  assert.deepEqual(capAll(['wan', 'example_capability', 'multi_wan']), { state: 'unknown', reason: '' });
  assert.deepEqual(capAll(['wan', 'graph_labels']), GRANTED);
});
