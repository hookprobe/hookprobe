// Unit tests for the WIFI.TXT region keys (ADR 0073 G50 country, G54 utc_offset) in src/store/configBuild.ts: the
// editor validates them like the device's wificfg.rs, writes them only when set, carries them from the keys in force,
// and knows them (a re-signed file must not drop a country the operator set).
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkWifi, buildWifi, wifiFormFrom, WIFI_KEYS, unknownKeys, type WifiForm } from '../../src/store/configBuild.ts';

const base: WifiForm = { ssid: 'Home', psk: 'correct horse battery', security: 'wpa2', channel: 'auto', maxClients: '' };

test('country and local time are written only when set', () => {
  assert.equal(buildWifi(base), 'ssid=Home\npsk=correct horse battery\n');
  assert.equal(buildWifi({ ...base, country: 'DE', utcOffset: '+02:00' }), 'ssid=Home\npsk=correct horse battery\ncountry=DE\nutc_offset=+02:00\n');
});

test('the editor refuses what the device refuses', () => {
  assert.deepEqual(checkWifi({ ...base, country: 'DE', utcOffset: '-03:30' }), []);
  assert.deepEqual(checkWifi({ ...base, utcOffset: '+14:00' }), []);
  for (const country of ['de', 'DEU', 'XZ', 'D1']) assert.equal(checkWifi({ ...base, country }).length, 1, country);
  for (const utcOffset of ['+02:10', '+15:00', '2:00', '+2:00', '-12:15']) assert.equal(checkWifi({ ...base, utcOffset }).length, 1, utcOffset);
});

test('the keys in force are carried, not dropped', () => {
  const keys = { ssid: 'Home', security: 'wpa2', country: 'GB', utc_offset: '+00:00', psk_set: true };
  assert.deepEqual(unknownKeys(keys, WIFI_KEYS), []);
  const f = wifiFormFrom(keys);
  assert.equal(f.country, 'GB');
  assert.equal(f.utcOffset, '+00:00');
});
