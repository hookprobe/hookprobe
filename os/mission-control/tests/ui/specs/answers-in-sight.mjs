// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// What became of an action can be read where the owner is (components/Answer.tsx). It used to stand at the top of a page, or
// behind the open panel: on a phone somebody who ended an isolation saw nothing happen. Without an action no page moves.
import { createPrivateKey, createPublicKey } from 'node:crypto';

const DEV = '00112233445566778899aabbccddeeff';
const PKCS8 = Buffer.from('302e020100300506032b657004220420' + '6d'.repeat(32), 'hex');   // a key for this test only
const PUBHEX = createPublicKey(createPrivateKey({ key: PKCS8, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');
const SIZES = [[390, 760], [1280, 640]];
const INSIDE = (e) => { const b = e.getBoundingClientRect(); return [b.top + 2, b.bottom - 2].every((y) => e.contains(document.elementFromPoint(b.left + 4, y))); };

export default async function (t) {
  const { page, ok, go, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000);
  let active = Array.from({ length: 14 }, (_, i) => ({ id: i + 1, kind: 'shield_allow', target: `shop${i + 1}.example`, expires_in_s: 600 }));
  const devices = Array.from({ length: 12 }, (_, i) => ({ id: i + 1, ip: `10.66.0.${i + 10}`, mac: `02:00:00:00:00:${(i + 16).toString(16)}`, hostname: `device-${i + 1}`, active: true, policy: 'full', first_seen: now - 9000, last_seen: now }));
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method(), f = new URLSearchParams(m === 'POST' ? r.request().postData() ?? '' : '');
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'c', next_seq: 1, max_ttl_s: 3600 }));
    if (p === '/api/devices') return r.fulfill(json({ count: devices.length, devices }));
    if (p === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], graph_forget: true, denied: {} }));
    if (p === '/api/graph/forget') return r.fulfill(json({ ok: false, refused: 'the store is busy' }));
    if (p === '/api/anchor') return r.fulfill(json({ vendor_key: null, owner_key: PUBHEX, owner_enrolled: true, owner_generation: 1, config_files_verified_by: 'owner', can: 'rotate', device_id: DEV, state: 'protected' }));
    if (p === '/api/config') return r.fulfill(json({ state: 'none', generation: 0, floor: 0, on_trial: false, needs_confirm: false, window_s: 300, elapsed_s: 0, auto_rollback: true, health: '',
      envelope: { format: 'HQMGMT1', device_id: DEV, epoch: '0102030405060708', next_seq: 5, generation: 0, digest: '00'.repeat(32), owner_enrolled: true } }));
    if (p === '/api/upload' && m === 'GET') return r.fulfill(json({ store: true, chunk_max: 16384, in_flight: null, recent: [], types: [{ type: 'config', cap: 16384, generation: 0, source: 'boot', applies: 'live' }] }));
    if (p === '/api/upload/begin') return r.fulfill(json({ ok: false, refused: 're-authentication failed' }));
    if (p === '/api/reboot') return r.fulfill(json({ ok: false, refused: 'rate' }));
    if (p === '/api/dns') return r.fulfill(json({ lists: { blocked_domains: 3, allowed_domains: 0, block_file: 'loaded', allow_file: 'none', signed: true, generation: 1, skipped_lines: 0, truncated: 0, refused: null },
      policy: { encrypted_dns: 'block', private_relay: 'report' }, counters: { allowed: 1, blocked: 4 }, top_blocked: [], clients: [], recent: [] }));
    if (p === '/api/actions/revoke') { active = active.filter((a) => a.id !== Number(f.get('id'))); return r.fulfill(json({ ok: true })); }
    if (p === '/api/actions' && m === 'POST') return r.fulfill(json({ ok: false, refused: 're-authentication failed' }));
    if (p === '/api/actions') return r.fulfill(json({ active, audit: [] }));
    return r.fulfill(json({}, 404));
  });
  const answer = page.locator('p.answer[role=status]');
  const read = async (what) => ok(await seen(answer, 4000) && await (await page.waitForTimeout(150), answer.evaluate(INSIDE)), `${what}: the answer can be read without scrolling`);

  for (const [width, height] of SIZES) {
    const at = width < 768 ? 'on a phone' : 'on a low window';
    await page.setViewportSize({ width, height });
    await go('/protect/firewall', 1000);
    await page.click('.tab:has-text("Enforcement")'); await page.waitForTimeout(200);
    ok(!(await answer.count()) && await page.evaluate(() => scrollY) === 0, `${at}: a page that nobody touched does not move`);
    await page.locator('button:has-text("End now")').last().click();
    await read(`${at}, Protect, the last action in the list`);

    await go('/network/dns', 1000);
    await page.locator('button:has-text("End now")').last().click();
    await read(`${at}, Shield, the last action in the list`);

    await go('/network/devices', 1200);
    await page.locator('.dev-btn').last().click(); await page.waitForTimeout(300);
    await page.click('button:has-text("Isolate 1 h")'); await t.approve({ reason: 'a test', key: 'the old label password' });
    await read(`${at}, a device that is open`);
    ok((await answer.innerText()).startsWith('The device did not accept the password, so nothing changed.'), `${at}: a password that is not accepted is said in words`);
    await page.keyboard.press('Escape'); await page.waitForTimeout(300);
    await page.locator('.dev-btn').first().click(); await page.waitForTimeout(300);
    ok(!(await answer.count()), `${at}: another device does not show the answer about the one before`);
    await page.click('button:has-text("Erase its network history")'); await page.click('button:has-text("Erase for good")');
    await read(`${at}, a history that cannot be erased`);

    await go('/admin/config', 1000);
    await page.locator('button:has-text("Restart now")').last().click(); await t.approve({ reason: 'a test', key: 'the old label password' });
    await read(`${at}, a restart that the device refuses`);

    await go('/admin/identity', 1000);
    await page.click('[aria-label="Settings"] >> text=Signing key'); await page.waitForTimeout(200);
    await page.click('text=Import a backup');
    // a file that holds something else, one that is no text of a key, and a locked backup that is cut off
    for (const [kind, body] of [['', btoa('not a key')], ['', '%%%'], ['ENCRYPTED ', btoa('0\x82')]]) {
      await page.fill('textarea', `-----BEGIN ${kind}PRIVATE KEY-----\n${body}\n-----END ${kind}PRIVATE KEY-----`);
      if (kind) await page.locator('.pcard[aria-label="Signing key"] label:has-text("Backup passphrase") input').last().fill('a passphrase');
      await page.click('.pcard[aria-label="Signing key"] button:text-is("Import")');
      await read(`${at}, a ${kind ? 'locked backup' : 'signing key'} that cannot be read (${body})`);
      ok(await answer.innerText() === 'This is not a key backup file.', `${at}: and it says so`);
    }
  }

  // settings need a key that can sign; it stays in the browser, so this comes after both sizes
  await page.fill('textarea', `-----BEGIN PRIVATE KEY-----\n${PKCS8.toString('base64')}\n-----END PRIVATE KEY-----\n`);
  await page.click('.pcard[aria-label="Signing key"] button:text-is("Import")'); await seen(page.locator('text=Key imported.'), 4000);
  for (const [width, height] of SIZES) {
    await page.setViewportSize({ width, height });
    await go('/network/wifi', 1200);
    await page.fill('input[placeholder="HookProbe-Home"]', 'Popescu-Home'); await page.fill('input[type=password]', 'correct horse battery');
    await page.click('button:has-text("Review and apply live")'); await page.waitForTimeout(300);
    await page.click('button:has-text("Sign and upload the bundle")'); await t.approve({ key: 'label-password-0001' });
    await read(`${width < 768 ? 'on a phone' : 'on a low window'}, settings that the device refuses`);
  }
}
