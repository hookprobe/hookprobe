// What a click does is said before it is done: ending an isolation or a held address gives traffic back, a new signing key
// takes the place of the old one, and an update restarts the device by itself (upload.rs, TRIAL_REBOOT).
export default async function (t) {
  const { page, ok, go, vis } = t;
  const ended = [];
  let active = [{ id: 7, kind: 'isolate', target: '02:00:00:00:00:07', expires_in_s: 600 }, { id: 8, kind: 'hold_ip', target: '192.0.2.8', expires_in_s: 600 }, { id: 9, kind: 'shield_allow', target: 'shop.example', expires_in_s: 600 }];
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'c', next_seq: 1, max_ttl_s: 3600 }));
    if (p === '/api/actions/revoke') {
      const id = Number(new URLSearchParams(r.request().postData() ?? '').get('id'));
      ended.push(id); active = active.filter((a) => a.id !== id);
      return r.fulfill(json({ ok: true }));
    }
    if (p === '/api/actions') return r.fulfill(json({ active, audit: [] }));
    return r.fulfill(json({}, 404));
  });
  await go('/protect/firewall', 1200);
  await page.click('.tab:has-text("Enforcement")'); await page.waitForTimeout(200);
  const card = page.locator('.pcard', { hasText: 'Isolation and other actions' });
  const end = (what) => card.locator('.prow, tr, li, .pcard-row', { hasText: what }).locator('button:has-text("End now")').first().click();
  const sheet = page.locator('.approve-sheet');
  await end('02:00:00:00:00:07');
  ok(await vis(sheet.locator('text=Let this device back in?')) && ended.length === 0, 'isolation: asked before it ends');
  await page.keyboard.press('Escape'); await page.waitForTimeout(300);
  ok(ended.length === 0 && await vis(card.locator('text=02:00:00:00:00:07')), 'cancelled: the device stays isolated');
  await end('02:00:00:00:00:07'); await t.approve(); await page.waitForTimeout(400);
  ok(ended.join() === '7', 'confirmed: it ends');
  await end('192.0.2.8');
  ok(await vis(sheet.locator('text=Let this address through again?')) && ended.length === 1, 'held address: asked before it ends');
  await t.approve(); await page.waitForTimeout(400);
  await end('shop.example'); await page.waitForTimeout(500);
  ok(ended.join() === '7,8,9' && !(await vis(sheet)), 'an exception in Shield ends at once: that only protects more');

  await go('/admin/identity', 1200);
  ok(await vis(page.locator('[aria-label="Operating system"] >> text=restarts by itself to start the new one')), 'update: the card says that the device restarts by itself');
}
