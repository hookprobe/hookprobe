// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet" on a device (/investigate/trace, TraceApp.tsx; docs/design/follow-the-packet.md).
//  - live updates change text, not the picture; a connection that ends becomes history; an answer that was overtaken
//    is ignored; no answer and nothing to follow are said; text from the device never becomes markup;
//  - demo data and live rows are never on one screen; every request is a GET.
export default async function (t) {
  const { page, ok, go, vis, seen, shot } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const node = (text) => page.locator('.jn', { hasText: text });
  const step = (verb) => page.locator('.js', { has: page.locator('.js-verb', { hasText: new RegExp(`^${verb}$`) }) });
  const text = async (sel) => (await page.locator(sel).first().innerText().catch(() => '')).replace(/\s+/g, ' ');
  const details = () => text('section[aria-label="Details"]');
  const facts = () => text('.tr-facts');

  // ── a device ───────────────────────────────────────────────────────────────────────────────────
  const now = Math.floor(Date.now() / 1000);
  const F = (o = {}) => ({ id: 'flow:heqk:3:77', ts: now - 40, src_ip: '10.99.0.7', src_port: 51000, dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp', conn_state: 'active', orig_bytes: 900, resp_bytes: 0, ...o });
  const D = (o = {}) => ({ id: 'det:heqk:5', ts: now - 30, rule_id: 1200113, rule_msg: 'Port scan (DROP, framedrop)', category: 'port_scan', severity: 2, mitre: 'T1046', src_ip: '10.99.0.8', dst_ip: '10.99.0.1', dst_port: 22, confidence: 0.9, ...o });
  let flows = [F()], dets = [D()], down = false, noIncident = false, noGraph = false, asked = [];
  await page.route('**/api/**', (r) => {
    const u = new URL(r.request().url()), p = u.pathname;
    asked.push(`${r.request().method()} ${p}`);
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
    if (down) return r.fulfill(json({}, 503));
    if (p === '/api/flows') return r.fulfill(json({ flows, count: flows.length }));
    if (p === '/api/detections') return r.fulfill(json({ detections: dets, count: dets.length }));
    if (p === '/api/devices') return r.fulfill(json({ count: 1, devices: [{ id: 'd1', ip: '10.99.0.7', mac: null, first_seen: now - 900, last_seen: now, hostname: '<img src=x onerror=window.pwned=1>' }] }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 1, incidents: [{ id: 'inc:heqk:10.99.0.8', ts: now, title: 'Scan', device_ip: '10.99.0.8', priority: 'HIGH', status: 'open', threat_score: 1 }] }));
    if (p.startsWith('/api/incidents/') && noIncident) return r.fulfill(json({}, 503));
    if (p === '/api/evidence/graph' && noGraph) return r.fulfill(json({}, 503));
    if (p === '/api/incidents/inc%3Aheqk%3A10.99.0.8') return r.fulfill(json({ id: 'inc:heqk:10.99.0.8', device_ip: '10.99.0.8', explanation: { related_events: ['det:heqk:5'] } }));
    if (p === '/api/network') return r.fulfill(json({ available: true, wan: { up: true, mode: 'dhcp', ip: '192.0.2.44', gateway: '192.0.2.1', vlan: 0, clients: 1 }, lan: { ip: '10.99.0.1', prefix: 24, cidr: '10.99.0.0/24' } }));
    if (p === '/api/evidence/graph') return r.fulfill(json({ node: 'ip:10.99.0.7', node_count: 2, edge_count: 1, nodes: [{ id: 'ip:10.99.0.7', type: 'Device', label: '10.99.0.7' }, { id: 'conn:203.0.113.9:443', type: 'Connection', label: '203.0.113.9:443' }], edges: [{ src: 'ip:10.99.0.7', type: 'connected_to', dst: 'conn:203.0.113.9:443' }] }));
    return r.fulfill(json({}, 404));
  });
  const poll = async () => { await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange'))); await page.waitForTimeout(500); };

  t.at = 'device: list and trace';
  await go('/investigate/trace/', 1800);
  ok(await page.locator('.tr-rows tbody tr').count() === 2, 'device: lists its connection and its detection');
  ok(!(await page.locator('.jn').count()), 'device: nothing is drawn before something is chosen');
  await page.click('.tr-open:has-text("203.0.113.9:443")'); await page.waitForTimeout(300);
  ok(/Live · updated/.test(await text('.tr-head')) && !/DEMO DATA/.test(await text('main')), 'device: live, and no demo data on the screen');
  ok(/Sent, no answer seen/.test(await facts()) && /1 inferred, 1 not seen/.test(await facts()), 'device: no answer yet, the way out is not seen');
  ok(!(await page.evaluate(() => window.pwned)) && await vis(node('<img src=x')), 'device: a device name is text, never markup');
  await shot('live', true);

  t.at = 'device: live update';
  await page.evaluate(() => { document.querySelectorAll('.jn')[0].dataset.kept = '1'; document.querySelector('.jc-view').dataset.kept = '1'; });
  await node('<img').click();
  flows = [F({ resp_bytes: 5000 })]; await poll();
  ok(/Answered/.test(await facts()) && await vis(step('answered')) && !(await step('answered').evaluate((e) => e.classList.contains('js--off'))), 'live update: the answer appears, lit like the rest');
  ok(await page.locator('.jn').first().getAttribute('data-kept') === '1' && await page.locator('.jc-view').getAttribute('data-kept') === '1' && await node('<img').getAttribute('aria-pressed') === 'true', 'live update: boxes are changed, not drawn again, and the choice stays');
  flows = [F({ resp_bytes: 10 })]; await poll();
  await node('203.0.113.9').click(); await page.waitForTimeout(100);
  ok(/4\.9 KB/.test(await details()), 'live update: an answer that was overtaken is ignored');
  flows = [F({ id: 'flow:heqk:4:99', src_port: 51001, dst_ip: '203.0.113.10' })]; await poll();
  ok(/History: the device no longer lists this/.test(await text('.tr-head')) && /Last listed/.test(await facts()) && await page.locator('.jn').count() === 6, 'ended connection: kept and marked as history');
  down = true; await poll();
  ok(/Not updated since/.test(await text('.tr-head')), 'device stops answering: said, with the time of the last answer');
  down = false; await poll();
  ok(!/Not updated since/.test(await text('.tr-head')), 'device answers again: recovers by itself');
  noGraph = true;
  await node('<img').click(); await page.click('button:has-text("Show linked evidence")'); await page.waitForTimeout(400);
  ok(/Cannot read the evidence graph/.test(await details()) && !/holds nothing/.test(await details()), 'evidence graph: a failed request is not called an empty graph');
  noGraph = false; await page.click('button:has-text("Show linked evidence")'); await page.waitForTimeout(400);
  ok(/connected to/.test(await details()) && /203\.0\.113\.9:443/.test(await details()), 'evidence graph: what the device links to this address');

  t.at = 'device: detection and entry points';
  flows = [F()];
  await go('/investigate/trace/?incident=inc%3Aheqk%3A10.99.0.8', 2200);
  ok(/Blocked here/.test(await facts()) && await page.locator('.jn').count() === 3, 'incident: opens its newest detection, which ends at the rule');
  noIncident = true;
  await go('/investigate/trace/?incident=inc%3Aheqk%3A10.99.0.8', 2200);
  ok(await vis(page.locator('text=Cannot read this incident right now')) && !(await page.locator('.tr-rows tbody tr').count()) && !(await page.locator('.jn').count()), 'incident that cannot be read: said, and nobody else\'s traffic is listed');
  noIncident = false; await poll();
  ok(/Blocked here/.test(await facts()), 'incident: read at the next poll');
  await go('/investigate/trace/', 1800);
  await page.selectOption('.tr-filters select >> nth=0', '10.99.0.7'); await poll(); await poll();
  ok(await page.locator('.tr-filters select').first().inputValue() === '10.99.0.7' && await page.locator('.tr-rows tbody tr').count() === 1 && !(await page.locator('.jn').count()), 'device filter: stays chosen through polls, and opens nothing by itself');
  await page.locator('.tr-open').first().focus(); await poll();
  ok(await page.evaluate(() => document.activeElement?.classList.contains('tr-open')), 'list: a poll does not take the keyboard focus away');
  await go('/investigate/trace/?device=10.99.0.7', 2200);
  ok(/203\.0\.113\.9:443/.test(await facts()), 'device: opens its newest traffic');
  await page.click('button:has-text("Other traffic to this address")'); await page.waitForTimeout(200);
  ok(await page.locator('.tr-rows tbody tr').count() === 1 && await vis(page.locator('text=Only traffic to 203.0.113.9:443')), 'destination: lists the other traffic to it');
  await go('/investigate/trace/?id=flow:heqk:9:1', 1800);
  ok(await vis(page.locator('text=no longer in the device\'s list')), 'a link to traffic that is gone says so');
  down = true;
  await go('/investigate/trace/?id=flow:heqk:9:1', 1800);
  ok(await vis(page.locator('text=Cannot read this traffic from the device')) && !(await vis(page.locator('text=no longer in the device\'s list'))), 'a link while the device does not answer: said, not called gone');
  down = false;
  await page.click('button:has-text("Demo journeys")'); await page.waitForTimeout(300);
  ok(await vis(page.locator('.hp-banner--sample:has-text("DEMO DATA")')) && !(await page.locator('.tr-rows').count()) && !/10\.99\.0\./.test(await text('main')), 'demo on a device: banner, and no live row beside it');

  t.at = 'device: links';
  await go('/detect/feed', 1500);
  ok(await page.locator('a:has-text("Follow the packet")').first().getAttribute('href') === '/investigate/trace?id=det%3Aheqk%3A5', 'Detect: a detection links to its trace');
  await go('/network/devices', 1500);
  await page.click('.dev-btn'); await page.waitForTimeout(300);
  ok(await page.locator('.drawer a:has-text("Follow this device\'s traffic")').getAttribute('href') === '/investigate/trace?device=10.99.0.7', 'My Network: a device links to its traffic');

  t.at = 'device: empty and error';
  flows = []; dets = [];
  await go('/investigate/trace/', 1800);
  ok(await vis(page.locator('text=No connection is listed and nothing was detected')), 'empty: said in words');
  down = true;
  await go('/investigate/trace/', 2200);
  ok(await vis(page.locator('text=Cannot read traffic from this device right now')) && !(await page.locator('.jn').count()), 'error: said, and no demo data fills the gap');
  ok(asked.every((a) => a.startsWith('GET ')), 'read-only: every request is a GET');
  await page.unroute('**/api/**');
}
