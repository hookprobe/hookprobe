// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A Wi-Fi channel is the owner's choice only when the owner made it. `/api/network` reports the channel the radio is on; a
// signed `channel` holds the access point there for good (kernel: `fixed` in ari.rs, reason `owner_channel`). So without a
// Wi-Fi section in force (the Wi-Fi of the first start, or one from the boot card) both forms start from Auto, and with one
// they keep what its keys say. The file is read from what the page sends.
// The same for the rest: `chosen` has only what the owner chose (also in the WIFI.TXT of the boot card), and the device decides
// what is missing. `security=wpa2` has to be in the file: without it the device runs WPA3 and WPA2.
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';

const DEV = '00112233445566778899aabbccddeeff';
const PKCS8 = Buffer.from('302e020100300506032b657004220420' + '72'.repeat(32), 'hex');
const PEM = `-----BEGIN PRIVATE KEY-----\n${PKCS8.toString('base64')}\n-----END PRIVATE KEY-----\n`;
const PUBHEX = createPublicKey(createPrivateKey({ key: PKCS8, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');

export default async function (t) {
  const { page, ok, go } = t;
  const st = { chunks: [], keys: null, radio: 36, says: {} };
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/network') return r.fulfill(json({ available: true, wifi: { ssid: 'HookProbe-Setup-7c1e', channel: st.radio, width_mhz: 80, security: 'WPA3', source: st.keys ? 'bundle' : 'setup (per-device credential)', ...st.says } }));
    if (p === '/api/anchor') return r.fulfill(json({ vendor_key: null, owner_key: PUBHEX, owner_enrolled: true, owner_generation: 1, config_files_verified_by: 'owner', can: 'rotate', device_id: DEV, state: 'protected' }));
    if (p === '/api/config') return r.fulfill(json({ state: 'committed', generation: 4, floor: 4, on_trial: false, needs_confirm: false, window_s: 300, elapsed_s: 0, auto_rollback: true, health: '',
      sections: { wan: { present: true, digest: 'aa' }, wifi: { present: !!st.keys, digest: st.keys ? 'bb' : null }, policy: { present: false, digest: null } }, policy_text: null,
      wan_keys: { mode: 'dhcp', pppoe_pass_set: false }, wifi_keys: st.keys,
      envelope: { format: 'HQMGMT1', device_id: DEV, epoch: '0102030405060708', next_seq: 5, generation: 4, digest: '00'.repeat(32), owner_enrolled: true } }));
    if (p === '/api/upload' && m === 'GET') return r.fulfill(json({ store: true, chunk_max: 16384, in_flight: st.inFlight ?? null, recent: [], types: [{ type: 'config', cap: 16384, generation: 4, source: 'upload', applies: 'live' }] }));
    if (p === '/api/upload/begin') return r.fulfill(json({ ok: true, id: 'u1', chunk_max: 16384 }));
    if (p === '/api/upload/chunk') { st.chunks.push(r.request().postDataBuffer()); return r.fulfill(json({ ok: true })); }
    if (p === '/api/upload/finish') { const box = Buffer.concat(st.chunks); st.inFlight = { id: 'u1', type: 'config', size: box.length, received: box.length, verified: true, type_code: 9, generation: 5, digest: createHash('sha256').update(box.subarray(512)).digest('hex') }; return r.fulfill(json({ ok: true, ...st.inFlight })); }
    if (p === '/api/upload/activate') { st.inFlight = null; return r.fulfill(json({ ok: true, activated: true, applies: 'live', reboot_required: false, needs_confirm: true, generation: 5 })); }
    return r.fulfill(json({}, 404));
  });
  await go('/admin/identity', 1200);
  await page.click('[aria-label="Settings"] >> text=Signing key'); await page.waitForTimeout(300);
  await page.click('text=Import a backup'); await page.fill('textarea', PEM);
  await page.click('.pcard[aria-label="Signing key"] button:text-is("Import")'); await page.waitForTimeout(800);

  const sheet = page.locator('[role=dialog][aria-labelledby="wifi-sheet-title"]');
  /** Change the password in the sheet; the Wi-Fi lines of the file that the device gets. The file is a head of 512 bytes, then text. */
  const sent = async () => {
    st.chunks = [];
    await go('/network/wan', 1500);
    await page.click('section[aria-label="Wi-Fi"] button:has-text("Change password")'); await page.waitForTimeout(600);
    await sheet.locator('label:has-text("New Wi-Fi password") input').fill('a new home password');
    await sheet.locator('label:has-text("Device password") input').fill('label-password-0001');
    await sheet.locator('button:has-text("Change password")').click(); await page.waitForTimeout(1500);
    await page.keyboard.press('Escape');
    return Buffer.concat(st.chunks).subarray(512).toString('latin1');
  };
  const chip = (c) => page.locator('[aria-label="Channel"] button', { hasText: new RegExp(`^${c}$`) });
  const on = async (c) => await chip(c).getAttribute('aria-pressed') === 'true';
  /** The lines that the review of the advanced form shows, as one text. */
  const review = async () => {
    await page.fill('input[type=password]', 'correct horse battery');
    await page.click('button:has-text("Review and apply live")'); await page.waitForTimeout(400);
    const text = await page.locator('.drawer', { hasText: 'Apply all three together' }).innerText();
    await page.keyboard.press('Escape'); await page.waitForTimeout(200);
    return text;
  };

  // No Wi-Fi section in force; the radio is on 36 because the device found it best.
  let file = await sent();
  ok(file.includes('psk=a new home password') && !file.includes('channel='), 'sheet, first Wi-Fi: the channel the radio is on is not signed as the owner\'s choice');
  await go('/network/wifi', 1500);
  ok(await on('Auto') && !(await on('36')), 'advanced form, first Wi-Fi: it starts from Auto, not from the channel of the moment');
  ok(!/channel=/.test(await review()), 'advanced form, first Wi-Fi: the review names no channel, neither as old nor as new');
  await chip('44').click();
  ok(await on('44') && /channel=44/.test(await review()), 'advanced form: a channel that the owner picks is in the file');

  // A radar channel cannot be signed. It used to block the sheet of an owner who wanted a new password.
  st.radio = 52;
  file = await sent();
  ok(file.includes('psk=a new home password') && !file.includes('channel='), 'sheet, radio on 52: the password can be changed, and no channel is signed');

  // A Wi-Fi section in force: its channel stays, wherever the radio is now.
  st.keys = { ssid: 'Popescu-Home', security: 'wpa3-transition', channel: '44', psk_set: true };
  file = await sent();
  ok(/channel=44\n/.test(file), 'sheet, channel 44 in the signed settings: it is sent again');
  await go('/network/wifi', 1500);
  ok(await on('44'), 'advanced form, channel 44 in the signed settings: it starts from 44');
  st.keys = { ssid: 'Popescu-Home', security: 'wpa3-transition', psk_set: true };
  file = await sent();
  ok(file.includes('ssid=Popescu-Home') && !file.includes('channel='), 'sheet, no channel in the signed settings: it stays Auto');

  // The Wi-Fi comes from the boot card: the device says what the owner chose there, and what it runs.
  const secure = async (name) => await page.locator('[aria-label="Security"] button', { hasText: new RegExp(`^${name.replace(/[+]/g, '[+]')}$`) }).getAttribute('aria-pressed') === 'true';
  st.keys = null; st.radio = 44;
  st.says = { security_mode: 'wpa3-transition', chosen: { psk_set: true, channel: '40', max_clients: '20', country: 'DE', utc_offset: '+02:00' } };
  file = await sent();
  ok(['channel=40', 'max_clients=20', 'country=DE', 'utc_offset=+02:00'].every((l) => file.includes(`${l}\n`)), 'sheet, Wi-Fi from the boot card: a new password keeps the channel, the country, the local time and the limit that the owner chose');
  ok(!file.includes('security='), 'sheet: the security that the device chose by itself is not signed as the owner\'s choice');
  await go('/network/wifi', 1500);
  ok(await on('40') && await secure('WPA3 + WPA2') && !/security=/.test(await review()), 'advanced form: it shows the security that runs, and leaves it to the device');
  await page.locator('[aria-label="Security"] button', { hasText: /^WPA2$/ }).click();
  ok(await secure('WPA2') && /security=wpa2/.test(await review()), 'advanced form: WPA2 that the owner picks is in the file');
  st.says = { security_mode: 'wpa2', chosen: null };
  await go('/network/wifi', 1500);
  ok(await on('Auto') && await secure('WPA2') && !/security=/.test(await review()), 'advanced form, nothing chosen and WPA2 on the radio: shown, not signed');

  // WPA2 in the signed settings: a new password does not bring WPA3 back.
  st.says = { security_mode: 'wpa2', chosen: { psk_set: true, security: 'wpa2' } }; st.keys = { ssid: 'Popescu-Home', security: 'wpa2', psk_set: true };
  file = await sent();
  ok(file.includes('security=wpa2\n'), 'sheet, WPA2 in the signed settings: it stays');
  // A choice that this page does not know would be lost.
  st.keys = null; st.says = { security_mode: 'wpa2', chosen: { psk_set: true, hidden: '1' } };
  await go('/network/wan', 1500);
  await page.click('section[aria-label="Wi-Fi"] button:has-text("Change password")'); await page.waitForTimeout(600);
  ok(await t.vis(sheet.locator('text=This device has settings this screen cannot keep')), 'sheet: a choice that it does not know is not dropped in silence');
}
