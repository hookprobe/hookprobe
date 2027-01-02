// Unit tests for the WIFI.TXT region keys (ADR 0073 G50 country, G54 utc_offset) and for the security in src/store/configBuild.ts: the
// editor validates them like the device's wificfg.rs, writes them only when set, carries them from the keys in force,
// and knows them (a re-signed file must not drop a country the operator set).
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkWifi, buildWifi, wifiFormFrom, WIFI_KEYS, unknownKeys, type WifiForm } from '../../src/store/configBuild.ts';

const base: WifiForm = { ssid: 'Home', psk: 'correct horse battery', security: '', channel: 'auto', maxClients: '' };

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

test('WPA2 is written: without the line the device takes its own default, WPA3 with WPA2', () => {
  for (const security of ['wpa2', 'wpa3', 'wpa3-transition'] as const) assert.equal(buildWifi({ ...base, security }), `ssid=Home\npsk=correct horse battery\nsecurity=${security}\n`);
  assert.match(buildWifi({ ...wifiFormFrom({ ssid: 'Home', security: 'wpa2' }), psk: base.psk }), /^security=wpa2$/m);
});

test('what the owner did not choose is not written, so that the device goes on deciding it', () => {
  assert.equal(buildWifi({ ...wifiFormFrom({ ssid: 'Home', psk_set: true }), psk: base.psk }), 'ssid=Home\npsk=correct horse battery\n');
  assert.equal(buildWifi({ ...wifiFormFrom({ psk_set: true, channel: '40', max_clients: '20', country: 'DE', utc_offset: '+02:00' }), ssid: 'Home', psk: base.psk }),
    'ssid=Home\npsk=correct horse battery\nchannel=40\nmax_clients=20\ncountry=DE\nutc_offset=+02:00\n');
  for (const none of [null, undefined]) assert.equal(wifiFormFrom(none).security, '');
});

test('a 64-digit hex key goes with WPA2 or with no choice, as on the device', () => {
  const psk = 'ab'.repeat(32);
  for (const security of ['', 'wpa2'] as const) assert.deepEqual(checkWifi({ ...base, psk, security }), []);
  for (const security of ['wpa3', 'wpa3-transition'] as const) assert.equal(checkWifi({ ...base, psk, security }).length, 1, security);
});
