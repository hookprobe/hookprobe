// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet": a connection the device refused to a private network upstream (/investigate/trace, TraceApp.tsx;
// docs/design/follow-the-packet.md). The device lists them in `blocked` of GET /api/lan-access (http.rs, render_lan_access).
//  - a refusal is listed with the connections and the detections, and its journey ends at the decision: nothing after it;
//  - both steps are what the device recorded; packets are counted, and the times count back from the reading;
//  - a reading changes the numbers in place; a list that cannot be read is said, and what was shown stays;
//  - a row the device no longer holds becomes history; a device without the list shows none and says nothing wrong;
//  - the device of a refusal is found by its hardware address, never by an address that another device has by now;
//  - Protect's card of refused connections leads to the journey of each row, and counts packets as the device does;
//  - text from the device never becomes markup; every request is a GET.
export default async function (t) {
  const { page, ok, go, vis } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const text = async (sel) => (await page.locator(sel).first().innerText().catch(() => '')).replace(/\s+/g, ' ');
  const details = () => text('section[aria-label="Details"]');
  const facts = () => text('.tr-facts');
  const rows = page.locator('.tr-rows tbody tr');
  const now = Math.floor(Date.now() / 1000);
  // As heqk writes a row: the hardware address, the address at the last try, and ages in seconds.
  const B = (o = {}) => ({ device: '02:00:00:00:00:51', src: '10.99.0.7', dst: '192.168.1.50', dport: 631, proto: 'tcp', count: 3, first_seen_s_ago: 600, last_seen_s_ago: 20, ...o });
  const PING = B({ device: '02:00:00:00:00:52', src: '10.99.0.9', dst: '192.168.1.1', dport: 0, proto: 'icmp', count: 1, first_seen_s_ago: 90, last_seen_s_ago: 90 });
  const DEVICES = [{ id: 'd1', ip: '10.99.0.7', mac: '02:00:00:00:00:51', first_seen: now - 900, last_seen: now, hostname: '<img src=x onerror=window.pwned=1>' }];
  let blocked = [B(), PING], lan = 'ok', devices = DEVICES;
  const asked = [];
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    asked.push(`${r.request().method()} ${p}`);
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
    if (p === '/api/flows') return r.fulfill(json({ flows: [{ id: 'flow:heqk:3:77', ts: now - 300, src_ip: '10.99.0.7', src_port: 51000, dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp', conn_state: 'active', orig_bytes: 900, resp_bytes: 5000 }], count: 1 }));
    if (p === '/api/detections') return r.fulfill(json({ detections: [], count: 0 }));
    if (p === '/api/devices') return r.fulfill(json({ count: devices.length, devices }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 0, incidents: [] }));
    if (p === '/api/lan-access') {
      if (lan === 'down') return r.fulfill(json({}, 503));
      if (lan === 'none') return r.fulfill(json({}, 404));
      return r.fulfill(json({ default: 'block', counts: { refused: 4, allowed_by_owner: 0, allowed_by_policy: 0, exception_refused_by_guardrail: 0 }, blocked, exceptions: [] }));
    }
    return r.fulfill(json({}, 404));
  });
  const poll = async () => { await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange'))); await page.waitForTimeout(500); };
  const row = (word) => page.locator('.tr-rows tbody tr', { hasText: word });

  t.at = 'refused: the list';
  await go('/investigate/trace', 1800);
  const listed = await text('.tr-rows tbody');
  ok(await rows.count() === 3 && await row('Refusal').count() === 2, `refused: the two refusals are listed with the connection (${await rows.count()} rows)`);
  ok(/192\.168\.1\.50:631 · Blocked: private network upstream, 3 packets/.test(listed) && /192\.168\.1\.1 · Blocked: private network upstream, 1 packet(?!s)/.test(listed), 'refused: where it was heading and how many packets; a ping without a port');
  ok(/^\s*\S+ Refusal/.test(await text('.tr-rows tbody tr')), 'refused: the newest try is first, before the older connection');

  t.at = 'refused: the journey';
  await page.click('.tr-open:has-text("192.168.1.50:631")'); await page.waitForTimeout(300);
  const head = await facts();
  ok(/Blocked here/.test(head) && /2 of 2 steps seen/.test(head), `refused: it ends at the decision, and both steps are what the device recorded (“${head.slice(0, 70)}”)`);
  ok(/From 10\.99\.0\.7/.test(head) && /To 192\.168\.1\.50:631/.test(head), 'refused: from and to in the header');
  const times = /First seen (\S+) · Last tried (\S+)/.exec(await text('main'));
  ok(!!times && times[1] !== times[2], `refused: the header gives the first try and the last, which are ten minutes apart (${times ? `${times[1]}, ${times[2]}` : 'not found'})`);
  ok(await page.locator('.jn').count() === 3 && await vis(page.locator('.jn', { hasText: 'Private network upstream' })) && !(await vis(page.locator('.jn', { hasText: '192.168.1.50' }))),
    `refused: nothing is drawn after the decision (${await page.locator('.jn').count()} boxes)`);
  ok(/Live · updated/.test(await text('.tr-head')) && !/DEMO DATA/.test(await text('main')), 'refused: live, and no demo data on the screen');
  ok(new URL(page.url()).searchParams.get('id') === 'refused:02:00:00:00:00:51|192.168.1.50|631|tcp', 'refused: the address of the page names the row');
  await page.locator('.jn', { hasText: 'Private network upstream' }).click(); await page.waitForTimeout(300);
  const d = await details();
  ok(/3 packets\. The device counts packets, not connections\./.test(d) && /First tried/.test(d) && /Last tried/.test(d), 'refused: the decision says how many packets, and when first and last');
  ok(/No record says that it was sent/.test(d) && /At most 32 rows/.test(d), 'refused: what is not recorded, and the limits of the list, are said');
  ok(await page.evaluate(() => !window.pwned) && await page.locator('main img[src="x"]').count() === 0, 'text from the device never becomes markup');

  t.at = 'refused: readings';
  await page.locator('.jn', { hasText: 'Private network upstream' }).evaluate((el) => { el.dataset.kept = '1'; });
  blocked = [B({ count: 7, last_seen_s_ago: 2 }), PING]; await poll();
  ok(/7 packets\./.test(await details()) && await page.locator('.jn[data-kept="1"]').count() === 1, 'reading: the count changes in place, and the picture is not drawn again');
  lan = 'down'; await poll();
  ok(/Not updated since/.test(await text('.tr-head')) && /7 packets\./.test(await details()), 'the list cannot be read: said with the time of the last reading, and what was shown stays');
  lan = 'ok'; await poll();
  ok(/Live · updated/.test(await text('.tr-head')), 'the list answers again: recovers by itself');
  blocked = [PING]; await poll();
  ok(/History: the device no longer lists this/.test(await text('.tr-head')) && /Last listed/.test(await facts()) && await page.locator('.jn').count() === 3, 'a row the device no longer holds: kept and marked as history');

  t.at = 'refused: opened from a device';
  blocked = [B(), PING];
  await go('/investigate/trace?device=10.99.0.9', 1800);
  ok(/Blocked here/.test(await facts()) && /To 192\.168\.1\.1(?!\d|:)/.test(await facts()), 'opened from a device: its newest record is the refused ping, shown without a port');
  ok(/Device 02:00:00:00:00:52|10\.99\.0\.9/.test(await facts()) && await rows.count() === 1, 'opened from a device: only what that device tried is listed');

  t.at = 'refused: a device without the list';
  lan = 'none';
  await go('/investigate/trace', 1800);
  ok(await rows.count() === 1 && await row('Refusal').count() === 0 && !/Not updated|Cannot read/.test(await text('main')), 'a device that does not report refusals: none is listed, and nothing is called a fault');
  await go(`/investigate/trace?id=${encodeURIComponent('refused:02:00:00:00:00:51|192.168.1.50|631|tcp')}`, 1800);
  ok(await vis(page.locator('text=Cannot read this traffic from the device right now')) && !(await page.locator('.jn').count()), 'a link to a refusal the device cannot give: said, and nothing is drawn');

  t.at = 'refused: the address has moved';
  // The ping's device has another address now, and the address it had belongs to another device.
  lan = 'ok';
  devices = [{ id: 'd2', ip: '10.99.0.9', mac: '02:00:00:00:00:99', first_seen: now - 60, last_seen: now, hostname: 'phone' },
    { id: 'd3', ip: '10.99.0.23', mac: '02:00:00:00:00:52', first_seen: now - 900, last_seen: now, mdns_name: 'Living-room TV' }];
  await go(`/investigate/trace?id=${encodeURIComponent('refused:02:00:00:00:00:52|192.168.1.1|0|icmp')}`, 1800);
  const moved = await text('main');
  ok(/Living-room TV to 192\.168\.1\.1: refused/.test(moved) && !/phone to 192/.test(moved), 'the address has moved: the device is the one with that hardware address, not the one at its old address');
  await page.locator('.jn').first().click(); await page.waitForTimeout(300);
  const who = await details();
  ok(/Address at the last try 10\.99\.0\.9/.test(who) && /Address now 10\.99\.0\.23/.test(who), 'the address has moved: both addresses are given, each as what it is');
  ok(/Its name Announced by the device itself\. Not checked\./.test(who), 'a name that the device announced: said to be its own word');
  await go('/investigate/trace?device=10.99.0.23', 1800);
  const under = (await page.locator('.tr-rows tbody').textContent().catch(() => '')) ?? '';
  ok(await row('Refusal').count() === 1 && /Living-room TV/.test(under) && /Living-room TV to 192\.168\.1\.1: refused/.test(await text('main')),
    `the address has moved: the refusal is listed under the address the device has now, and opened (${await row('Refusal').count()} row)`);
  await go('/investigate/trace?device=10.99.0.9', 1800);
  ok(await row('Refusal').count() === 0, 'the address has moved: and not under the device that has the old address');

  t.at = 'refused: from Protect';
  devices = DEVICES;
  await go('/protect/firewall', 1200);
  await page.click('.tab:has-text("Enforcement")'); await page.waitForTimeout(400);
  const card = page.locator('section[aria-label="Refused to private networks upstream"]');
  const cardText = (await card.innerText()).replace(/\s+/g, ' ');
  ok(/3 packets · last tried/.test(cardText) && /1 packet · last tried/.test(cardText) && !/\btimes?\b/.test(cardText), 'Protect: the card counts packets, as the device does');
  const link = card.locator('a', { hasText: 'Follow the packet' });
  ok(await link.count() === 2 && /underline/.test(await link.first().evaluate((el) => getComputedStyle(el).textDecorationLine)), 'Protect: each refused row leads to its journey, and the link is underlined');
  await page.setViewportSize({ width: 390, height: 844 }); await page.waitForTimeout(200);
  ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'Protect, on a phone: the longer row does not make the page scroll sideways');
  await page.setViewportSize({ width: 1440, height: 900 });
  await card.locator('a', { hasText: 'Follow the packet' }).first().click();
  await page.waitForURL(/\/investigate\/trace/); await page.waitForTimeout(1800);
  ok(new URL(page.url()).searchParams.get('id') === 'refused:02:00:00:00:00:51|192.168.1.50|631|tcp' && /Blocked here/.test(await facts()) && /To 192\.168\.1\.50:631/.test(await facts()),
    'Protect: the link opens the journey of that row, which ends at the decision');

  const wrote = asked.filter((a) => !a.startsWith('GET '));
  ok(wrote.length === 0 && asked.includes('GET /api/lan-access'), `read-only: every request is a GET (${wrote.join(', ') || 'none written'})`);
}
