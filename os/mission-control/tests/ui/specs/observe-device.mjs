// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Observe on a device (/observe/live, ObserveApp.tsx), where the trace of a connection starts (docs/design/follow-the-packet.md).
//  - a ping has no port: the device sends 0 in its place (mcstate.rs, flow_row), and neither page writes one;
//  - an update changes the text of a row and keeps the row, so the keyboard stays where it was;
//  - two lookups of one name in one second are two rows; every request is a GET.
export default async function (t) {
  const { page, ok, go } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const text = async (loc) => (await loc.first().innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
  const now = Math.floor(Date.now() / 1000);
  const F = (o = {}) => ({ id: 'flow:heqk:3:77', ts: now - 40, src_ip: '10.99.0.7', src_port: 51000, dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp', conn_state: 'active', orig_bytes: 900, resp_bytes: 5000, ...o });
  // As heqk writes a ping: no source port and no destination port, both 0. Its row lives 30 s, so it is never "idle".
  const PING = { id: 'flow:heqk:6:88', ts: now - 20, src_ip: '10.99.0.7', src_port: 0, dst_ip: '192.0.2.53', dst_port: 0, proto: 'icmp', conn_state: 'active', orig_bytes: 84, resp_bytes: 84 };
  const lookups = [28, 1].map((qtype) => ({ ts: now - 10, client: '10.99.0.7', qtype, name: 'example.net', verdict: 'allowed' }));
  let flows = [F(), PING];
  const asked = [];
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    asked.push(`${r.request().method()} ${p}`);
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
    if (p === '/api/flows') return r.fulfill(json({ flows, count: flows.length }));
    if (p === '/api/devices') return r.fulfill(json({ count: 0, devices: [] }));
    if (p === '/api/detections') return r.fulfill(json({ detections: [], count: 0 }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 0, incidents: [] }));
    if (p === '/api/dns') return r.fulfill(json({ recent: lookups, recent_count: lookups.length }));
    return r.fulfill(json({}, 404));
  });
  const row = (word) => page.locator('.obs-table tbody tr', { hasText: word });
  await page.clock.install();   // the page's own clock, so its next reading can be called for

  t.at = 'observe on a device: rows';
  await go('/observe/live', 1500);
  const tcp = await text(row('tcp ').locator('button')), ping = await text(row('icmp ').locator('button'));
  ok(tcp === 'tcp 10.99.0.7:51000 → 203.0.113.9:443 · active', `observe: a connection is written with its ports (“${tcp}”)`);
  ok(ping === 'icmp 10.99.0.7 → 192.0.2.53 · active', `observe: a ping is written without a port (“${ping}”)`);
  const asks = (await row('example.net').locator('button').allInnerTexts()).map((s) => s.trim().split(' ')[0]).sort();
  ok(asks.join() === 'A,AAAA', `observe: two lookups of one name in one second are two rows (${asks.join() || 'none'})`);

  t.at = 'observe on a device: a ping in the drawer';
  await row('icmp ').locator('button').click();
  const drawer = page.locator('.drawer');
  const facts = await text(drawer.locator('.dev-facts'));
  ok(/From ?10\.99\.0\.7 ?To ?192\.0\.2\.53 ?Protocol ?icmp/.test(facts) && !/:0\b/.test(facts), `observe: the details of a ping name no port (“${facts.slice(0, 70)}”)`);
  ok(await drawer.locator('a:has-text("Follow the packet")').getAttribute('href') === '/investigate/trace?id=flow%3Aheqk%3A6%3A88', 'observe: a connection links to its trace');
  await drawer.locator('.drawer-close').click();

  t.at = 'observe on a device: an update';
  const button = row('tcp ').locator('button');
  await button.focus();
  await row('tcp ').evaluate((e) => { e.dataset.kept = '1'; });
  flows = [F({ conn_state: 'idle' }), PING, F({ id: 'flow:heqk:4:99', ts: now - 5, src_port: 51001, dst_ip: '203.0.113.10' })];
  await page.clock.fastForward(10_000);
  await page.waitForTimeout(700);
  const after = await text(row('203.0.113.9:443').locator('button'));
  ok(after === 'tcp 10.99.0.7:51000 → 203.0.113.9:443 · idle' && await page.locator('.obs-table tbody tr').count() === 5, `observe: the next reading is shown (“${after}”)`);
  ok(await row('203.0.113.9:443').getAttribute('data-kept') === '1', 'observe: an update changes the text of a row and does not draw the row again');
  // The button itself: when a focused button is taken away, the page's body is "active", and its text holds every row.
  ok(await page.evaluate(() => { const a = document.activeElement; return !!a && a.matches('.obs-table button') && a.textContent.includes('203.0.113.9:443'); }), 'observe: an update does not take the keyboard focus away');

  t.at = 'observe on a device: the trace of a ping';
  await go('/investigate/trace/?id=flow:heqk:6:88', 2000);
  const head = await text(page.locator('.tr-facts'));
  ok(/From ?10\.99\.0\.7 ?To ?192\.0\.2\.53/.test(head) && /Protocol icmp/.test(head) && !/:0\b/.test(head), `trace of a ping: from and to without a port (“${head.slice(0, 90)}”)`);
  await page.locator('.jn', { hasText: '192.0.2.53' }).click();
  await page.waitForTimeout(150);
  const details = await text(page.locator('section[aria-label="Details"]'));
  ok(/None: a ping has no port/.test(details) && /one row for each ping identifier of the sending device, not for each address/.test(details) && !/each port|that port/i.test(details),
    'trace of a ping: its row is said to be one for each ping identifier, not for each port');
  ok(asked.length > 0 && asked.every((a) => a.startsWith('GET ')), 'read-only: every request is a GET');
  await page.unroute('**/api/**');
}
