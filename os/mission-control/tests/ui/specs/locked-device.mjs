// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A device that could not read its trust record at this start (kernel anchor/start.rs, Kept::Locked): it takes nothing new, and
// it looks like a new device. Every page and the first setup say so, and no page tells the owner to trust a key it refuses.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const KEY = '5b'.repeat(32), WHY = 'the trust record cannot be read';
  const floors = { wan: { current: 0, floor: 0 }, wifi: { current: 0, floor: 0 }, policy: 0, saved: null };
  const open = { vendor_key: KEY, device_id: '00112233445566778899aabbccddeeff', owner_key: null, trust_record: { state: 'protected', why: '' }, config_protected: true, state: 'protected', floors, owner_enrolled: false, owner_generation: 0, config_files_verified_by: 'vendor', can: 'enroll' };
  const shut = { ...open, trust_record: { state: 'locked', why: WHY }, state: 'locked', config_files_verified_by: 'nobody (locked)', can: 'nothing' };
  let anchor = shut, restarts = 0;
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'c', next_seq: 4 }));
    if (p === '/api/anchor') return r.fulfill(json(anchor));
    if (p === '/api/config') return r.fulfill(json({ state: 'none', generation: 0, floor: 0 }));
    if (p === '/api/upload') return r.fulfill(json({ store: true, chunk_max: 16384, recent: [], in_flight: null, types: [{ type: 'config', cap: 16384, generation: 0, source: 'none', applies: 'now' }] }));
    if (p === '/api/reboot') { restarts++; return r.fulfill(json({ ok: true })); }
    return r.fulfill(json({}, 404));
  });
  const notice = page.locator('[role="alert"][aria-label="Locked device"]');

  await go('/network/devices', 1000);
  ok(await seen(notice.locator('text=takes no changes')) && await vis(notice.locator(`text=Reason: ${WHY}.`)), 'every page says that the device is locked, with the reason the device gives');
  ok(await notice.locator('a[href="/admin/config"]').count() === 1 && await vis(notice.locator('text=That erases the device')), 'it leads to the restart, and says what the other way costs');

  await go('/admin/config', 1000);
  const who = page.locator('.pcard[aria-label="Who can change it"]');
  ok(await vis(who.locator('text=Nobody: it is locked')) && await vis(who.locator('text=not read')) && !(await vis(who.locator('text=The image key'))), 'configuration: nobody can change it, and the owner key was not read');
  ok(await vis(page.locator('button:has-text("Restart now")')), 'configuration: the restart is there');

  await go('/admin/identity', 800);
  await page.click('[aria-label="Settings"] >> text=Signing key'); await page.waitForTimeout(300);
  const card = page.locator('.pcard[aria-label="Signing key"]');
  await card.locator('label:has-text("Backup passphrase") input').fill('a long enough passphrase');
  await card.locator('label:has-text("Repeat it") input').fill('a long enough passphrase');
  await Promise.all([page.waitForEvent('download'), card.locator('button:has-text("Create key and download backup")').click()]);
  ok(await seen(card.locator('text=This device is locked and takes no key now. Restart it first.')) && !(await vis(card.locator('text=Make the device trust this key'))), 'signing key: no word about trusting a key that the device refuses');

  await go('/setup', 1000);
  ok(await seen(notice) && await vis(notice.locator('button:has-text("Restart now")')), 'first setup: the notice stands before the first step, with the restart in it');
  ok(await page.locator('button:has-text("Start"):not(:has-text("Restart"))').isDisabled(), 'first setup: it does not begin on a device that refuses it');
  await notice.locator('button:has-text("Restart now")').click(); await t.approve({ reason: 'locked', key: 'the old label password' });
  ok(await seen(notice.locator('text=Restarting')) && restarts === 1, 'first setup: the restart is sent');

  // The start after that reads its record again.
  anchor = open;
  for (const at of ['/network/devices', '/setup']) { await go(at, 1000); ok(!(await vis(notice)), `${at}: no notice on a device that is not locked`); }
  ok(await page.locator('button:has-text("Start")').isEnabled(), 'first setup: it begins again');
}
