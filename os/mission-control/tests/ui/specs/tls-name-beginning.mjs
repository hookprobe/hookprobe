// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A server name longer than 64 characters: the device keeps its END (`tlshello.rs`, `sni_keep`) and says `sni_cut`. The
// dots stand before the name on Observe, My Network and Intelligence, and a whole name reads as before.
export default async function (t) {
  const { page, ok, go, vis } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const row = (ja4, sni, more = {}) => ({ client: '10.66.0.7', ja4, sni, count: 2, last_ms: Date.now(), ioc: false, shield_bypass: false, ...more });
  const clients = [row('a', 'cdn.example.com', { sni_cut: true, shield_bypass: true }), row('b', 'cdn.example.com', { sni_cut: false }), row('c', 'whole.example.org', { sni_cut: false }), row('d', 'older.example.net')];
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/tls') return r.fulfill(json({ hellos: 8, clients }));
    if (p === '/api/devices') return r.fulfill(json({ count: 1, devices: [{ id: 'd7', ip: '10.66.0.7', mac: '02:00:00:00:00:07', first_seen: 1, last_seen: 2, label: 'Laptop', active: true }] }));
    return r.fulfill(json({}, 404));
  });
  await go('/network/devices', 1200);
  await page.locator('.dev-btn', { hasText: 'Laptop' }).first().click(); await page.waitForTimeout(400);
  const names = await page.locator('.net-tls').first().textContent();
  ok(names.split('cdn.example.com').length === 2 && names.includes('…cdn.example.com') && names.includes(' whole.example.org') && names.includes(' older.example.net'), `My Network: each name once, the dots before the one that is cut (${names})`);
  ok(await vis(page.locator('text=tried to reach …cdn.example.com')), 'the sentence about Shield has them too');
  await go('/observe/live', 1500);
  ok(await vis(page.locator('text=TLS to …cdn.example.com').first()) && await vis(page.locator('text=TLS to whole.example.org').first()), 'Observe: the dots, and a whole name without them');
  await page.locator('text=TLS to …cdn.example.com').first().click(); await page.waitForTimeout(400);
  ok(await vis(page.locator('text=The beginning of the name is missing. The device keeps at most its last 64 characters.')), 'the details say what is missing');
  await page.unroute('**/api/**');
}
