// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet" on a device (/investigate/trace, TraceApp.tsx; docs/design/follow-the-packet.md).
//  - live updates change text, not the picture; a connection that ends becomes history; an answer that was overtaken
//    is ignored; no answer and nothing to follow are said; text from the device never becomes markup;
//  - the evidence graph is followed through one chosen item at a time, one request for each, and only when asked;
//  - what the graph server holds about a detection is shown only where the device states that route;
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
  let flows = [F()], dets = [D()], down = false, noIncident = false, noGraph = false, many = false, cutWord, explains = false, asked = [], nodes = [], walks = [];
  // What the shipping route answers: around an address its rules and targets, around a rule the addresses it fired on.
  const near = (ip, rules, targets) => ({ node: `ip:${ip}`, nodes: [{ id: `ip:${ip}`, type: 'Device', label: ip }, ...targets.map((x) => ({ id: `conn:${x}`, type: 'Connection', label: x })), ...rules.map(([n, l]) => ({ id: `rule:${n}`, type: 'Threat', label: l }))],
    edges: [...targets.map((x) => ({ src: `ip:${ip}`, type: 'connected_to', dst: `conn:${x}` })), ...rules.map(([n]) => ({ src: `rule:${n}`, type: 'detected_on', dst: `ip:${ip}` }))] });
  const graph = { 'ip:10.99.0.7': near('10.99.0.7', [[1200116, 'Beaconing']], ['203.0.113.9:443']), 'ip:10.99.0.8': near('10.99.0.8', [[1200116, 'Beaconing'], [1200113, 'Port scan']], ['10.99.0.1:22']),
    'rule:1200116': { nodes: [{ id: 'rule:1200116', type: 'Threat', label: 'Beaconing' }], edges: ['10.99.0.7', '10.99.0.8'].map((ip) => ({ src: 'rule:1200116', type: 'detected_on', dst: `ip:${ip}` })) } };
  const wide = (id) => (id.startsWith('rule:') ? { nodes: [], edges: [{ src: id, type: 'detected_on', dst: `ip:10.98.0.${id.slice(5)}` }] } : near(id.slice(3), Array.from({ length: 8 }, (_, i) => [i + 1, `Rule ${i + 1}`]), []));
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
    if (p === '/api/capabilities' && explains) return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], graph_explain: true, denied: {} }));
    if (p === '/api/graph/explain' && u.searchParams.get('det') === '5') return r.fulfill(json({ det: 5, device: 3, address: '10.99.0.1', total: 1, others: 0, served: 1, complete: true, connections: [{ hop: 'own', kind: 'tcp', class: 'observed', port: 22, count: 4 }], asked: [], names: [] }));
    if (p === '/api/graph/walk' && explains) { walks.push(u.search); return r.fulfill(json({ total: 1, complete: true, next: null, edges: [{ hop: 'own', kind: 'tcp', class: 'observed', confidence_permille: 1000, from: 'd3', to: 'a1', port: 22, count: 4 }] })); }
    if (p === '/api/evidence/graph' && noGraph) return r.fulfill(json({}, 503));
    if (p === '/api/incidents/inc%3Aheqk%3A10.99.0.8') return r.fulfill(json({ id: 'inc:heqk:10.99.0.8', device_ip: '10.99.0.8', explanation: { related_events: ['det:heqk:5'] } }));
    if (p === '/api/network') return r.fulfill(json({ available: true, wan: { up: true, mode: 'dhcp', ip: '192.0.2.44', gateway: '192.0.2.1', vlan: 0, clients: 1 }, lan: { ip: '10.99.0.1', prefix: 24, cidr: '10.99.0.0/24' } }));
    if (p === '/api/evidence/graph') { const n = u.searchParams.get('node'); nodes.push(n); const a = many ? { ...wide(n), ...(cutWord === undefined ? {} : { truncated: cutWord }) } : graph[n]; return r.fulfill(a ? json(a) : json({ error: 'no such node' }, 404)); }
    return r.fulfill(json({}, 404));
  });
  const poll = async () => { await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange'))); await page.waitForTimeout(500); };

  t.at = 'device: list and trace';
  await go('/investigate/trace/', 1800);
  ok(await page.locator('.tr-rows tbody tr').count() === 2, 'device: lists its connection and its detection');
  ok(!(await page.locator('.jn').count()), 'device: nothing is drawn before something is chosen');
  await page.click('.tr-open:has-text("203.0.113.9:443")'); await page.waitForTimeout(300);
  ok(/Live · updated/.test(await text('.tr-head')) && !/DEMO DATA/.test(await text('main')), 'device: live, and no demo data on the screen');
  ok(/No answer seen/.test(await facts()) && !/Sent,|Checks passed/.test(await facts()) && /1 inferred, 1 not seen/.test(await facts()), 'device: no answer yet, the way out is not seen');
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
  await page.click('button:has-text("Fold the steps")'); await page.waitForTimeout(100);
  flows = [F({ resp_bytes: 9000 })]; await poll();
  ok(/8\.8 KB/.test(await details()) && await page.locator('.jn').count() === 4 && await vis(page.locator('button:has-text("Show the steps")')), 'live update: what the operator folded stays folded');
  await page.click('button:has-text("Show the steps")'); await page.waitForTimeout(100);
  flows = [F({ id: 'flow:heqk:4:99', src_port: 51001, dst_ip: '203.0.113.10' })]; await poll();
  ok(/History: the device no longer lists this/.test(await text('.tr-head')) && /Last listed/.test(await facts()) && await page.locator('.jn').count() === 6, 'ended connection: kept and marked as history');
  down = true; await poll();
  ok(/Not updated since/.test(await text('.tr-head')), 'device stops answering: said, with the time of the last answer');
  down = false; await poll();
  ok(!/Not updated since/.test(await text('.tr-head')), 'device answers again: recovers by itself');
  noGraph = true;
  await node('<img').click(); await page.click('button:has-text("Show linked evidence")'); await page.waitForTimeout(400);
  ok(/Cannot read the evidence graph/.test(await details()) && !/holds nothing/.test(await details()), 'evidence graph: a failed request is not called an empty graph');
  noGraph = false; nodes = []; await page.click('button:has-text("Try again")'); await page.waitForTimeout(600);
  ok(await page.evaluate(() => document.activeElement?.classList.contains('jk-list')), 'evidence graph: the keyboard goes on in the list');
  const g = await details();
  ok(/Linked directly/.test(g) && /sent traffic to 203\.0\.113\.9:443/.test(g) && /Beaconing fired on/.test(g), 'evidence graph: what the device links to this address');
  ok(nodes.join() === 'ip:10.99.0.7' && !/10\.99\.0\.8/.test(g), 'evidence graph: it goes no further by itself');
  const next = (name) => page.click(`[data-next] button:has-text("${name}")`).then(() => page.waitForTimeout(400));
  await next('Beaconing');
  ok(/Through Beaconing Beaconing fired on 10\.99\.0\.8/.test(await details()) && nodes.length === 2, 'evidence graph: through a chosen rule to the other device it fired on, one request');
  ok(await page.evaluate(() => document.activeElement?.classList.contains('jk-list')), 'evidence graph: the keyboard stays in the list');
  noGraph = true; await next('10.99.0.8');
  ok(/did not answer for 10\.99\.0\.8/.test(await details()) && /Through Beaconing/.test(await details()), 'evidence graph: no answer on the way is said, and what was found stays');
  noGraph = false; await page.click('.jk button:has-text("Try again")'); await page.waitForTimeout(400);
  const far = await details();
  ok(/Through 10\.99\.0\.8 /.test(far) && /Port scan fired on 10\.99\.0\.8/.test(far) && !/did not answer for/.test(far), 'evidence graph: on through that device');
  ok(/does not report when each was made or how sure it is/.test(far) && /does not mean that they talked to each other/.test(far), 'evidence graph: what the links do not say is said');
  ok(nodes.length === 3 && new Set(nodes).size === 3, 'evidence graph: nothing is asked twice');
  await shot('live-linked', true);
  await page.click('[data-traffic] button:has-text("10.99.0.8")'); await page.waitForTimeout(300);
  ok(await page.locator('.tr-filters select').first().inputValue() === '10.99.0.8' && await page.locator('.tr-rows tbody tr').count() === 1, 'evidence graph: another device in it opens its own traffic');
  many = true; nodes = [];
  await go('/investigate/trace/?device=10.99.0.7', 2200);
  await node('<img').click(); await page.waitForTimeout(100);
  ok(nodes.length === 0, 'evidence graph: not asked before the operator wants it');
  await page.click('button:has-text("Show linked evidence")'); await page.waitForTimeout(500);
  ok(nodes.length === 1 && await page.locator('[data-next] button').count() === 8 && /there can be more/.test(await details()), 'evidence graph: a long list is one request, and it says that the list may be cut');
  // the device's own word on it (`truncated`), where the answer carries one
  for (const [word, want, no] of [[false, null, /can be more|more than is shown/], [true, /says that it cut a long list, so there is more than is shown/, /can be more/]]) {
    cutWord = word; nodes = [];
    await go('/investigate/trace/?device=10.99.0.7', 2200);
    await node('<img').click(); await page.waitForTimeout(100);
    await page.click('button:has-text("Show linked evidence")'); await page.waitForTimeout(500);
    const d = await details();
    ok(nodes.length === 1 && await page.locator('[data-next] button').count() === 8 && (!want || want.test(d)) && !no.test(d), `evidence graph: the device says the long list was ${word ? 'cut: said as a fact' : 'not cut: no warning'}`);
  }
  cutWord = undefined;
  many = false;

  t.at = 'device: detection and entry points';
  flows = [F()];
  await go('/investigate/trace/?incident=inc%3Aheqk%3A10.99.0.8', 2200);
  ok(/Blocked here/.test(await facts()) && await page.locator('.jn').count() === 3, 'incident: opens its newest detection, which ends at the rule');
  ok(!(await page.locator('[data-network-history]').count()) && !asked.some((a) => a.includes('/api/graph/')), 'detection: no network history, and no request for it, on a device without that route');
  explains = true;
  await go('/investigate/trace/?id=det:heqk:5', 2200);
  ok(await seen(page.locator('[data-network-history] >> text=TCP port 22, 4 times'), 5000), 'detection: what the graph server holds about this device and address');
  // The button under the card (#3364) is on this page too. It reads only when pressed, and the journey does not change by it.
  const reach = page.locator('[data-network-history] [data-device-reach]');
  const drawn = async () => [await page.locator('.jn').count(), await page.locator('.js').count()].join();
  const before = await drawn();
  ok(await vis(reach.locator('button', { hasText: 'Where else did this device try to go?' })) && walks.length === 0, 'detection: the walk of the device is offered, and not asked for before the button is pressed');
  await reach.locator('button').click();
  ok(await seen(reach.locator('text=This device started connections to one address. No name is known for it.'), 5000) && walks.join() === '?dev=3&from=0', `detection: the walk is read once, for the device that the answer names (${walks})`);
  ok(await drawn() === before && before !== '0,0', `detection: the walk is a list under the card, and no step of the journey comes from it (${before})`);
  explains = false;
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
  ok(await page.locator('.tr-rows tbody tr').count() === 1 && await vis(page.locator('text=Only traffic to 203.0.113.9.')) && await vis(page.locator('text=another device may have used it at a different one')), 'destination: lists the other traffic to it');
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
