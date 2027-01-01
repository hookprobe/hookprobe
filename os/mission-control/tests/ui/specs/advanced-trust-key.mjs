// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A new owner with a static address leaves setup on its first page, for "Advanced", and has no key yet. That page lets them
// make one and lets the device trust it: before, the device refused everything signed there and the page did not say why.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const DEV = '00112233445566778899aabbccddeeff', PASS = 'advanced trust pass';
  const st = { key: null };
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/anchor') return r.fulfill(json({ vendor_key: 'cd'.repeat(32), owner_key: st.key, owner_enrolled: !!st.key, owner_generation: st.key ? 1 : 0, config_files_verified_by: st.key ? 'owner' : 'vendor', can: st.key ? 'rotate' : 'enroll', device_id: DEV, state: 'protected' }));
    if (p === '/api/anchor/enroll' && m === 'POST') { st.key = new URLSearchParams(r.request().postData()).get('public_key'); return r.fulfill(json({ ok: true, owner_generation: 1 })); }
    if (p === '/api/config') return r.fulfill(json({ state: 'none', generation: 0, floor: 0, on_trial: false, needs_confirm: false, window_s: 300, elapsed_s: 0, auto_rollback: true, health: '' }));
    if (p === '/api/upload') return r.fulfill(json({ store: true, chunk_max: 16384, in_flight: null, recent: [], types: [{ type: 'config', cap: 16384, generation: 0, source: 'boot', applies: 'live' }] }));
    return r.fulfill(json({}, 404));
  });
  await go('/network/wifi', 1500);
  await page.fill('input[placeholder="HookProbe-Home"]', 'Popescu-Home'); await page.fill('input[type=password]', 'correct horse battery');
  await page.click('button:has-text("Review and apply live")');
  const d = page.locator('.drawer', { hasText: 'Apply all three together' });
  ok(await seen(d.locator('text=Create key and download backup'), 5000) && await d.locator('[aria-label="Signing key"]').count() === 1, 'no key yet: this page makes one, asked once');
  await d.locator('label:has-text("Backup passphrase") input').fill(PASS); await d.locator('label:has-text("Repeat it") input').fill(PASS);
  const [dl] = await Promise.all([page.waitForEvent('download'), d.locator('text=Create key and download backup').click()]);
  const send = d.locator('button:has-text("Sign and upload the bundle")'), trust = d.locator('button:has-text("Make the device trust this key")');
  ok(await seen(send, 5000) && await send.isDisabled() && await vis(trust) && await trust.isDisabled(), 'the key is there: nothing can be sent before the device trusts it, and that waits for the backup');
  const chk = d.locator('[aria-label="Check your backup"]');
  await chk.locator('input[type=file]').setInputFiles(await dl.path()); await chk.locator('input[type=password]').fill(PASS);
  await chk.locator('button:has-text("Check backup")').click(); await page.waitForTimeout(1500);
  await trust.click(); await t.approve({ key: 'label-key' });
  ok(await seen(d.locator('button:has-text("Sign and upload the bundle"):enabled'), 5000) && !!st.key && await trust.count() === 0, 'the device trusts the key: the settings can be sent from the same page');
  await page.unroute('**/api/**');
}
