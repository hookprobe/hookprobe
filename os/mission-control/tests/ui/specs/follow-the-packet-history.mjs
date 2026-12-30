// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet" over time and for sources without an address (TraceApp.tsx; docs/design/follow-the-packet.md).
//  - a detection stays the same one when the device restarts and numbers its records afresh;
//  - its path stays when its connection ends; a box that is replaced hands the choice on;
//  - an incident grows, and says how many of its detections the device names; its error goes with its filter;
//  - an IPv6 source is never shown as an IPv4 address; detections without a source are counted, not denied;
//  - one page holds one live stream; the graph explorer and the incident say how items are linked.
export default async function (t) {
  const { page, ok, go, vis, seen, shot } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const node = (text) => page.locator('.jn', { hasText: text });
  const text = async (sel) => (await page.locator(sel).first().innerText().catch(() => '')).replace(/\s+/g, ' ');
  const details = () => text('section[aria-label="Details"]');
  const main = () => text('main');
  const rows = () => page.locator('.tr-rows tbody tr').count();
  const now = Math.floor(Date.now() / 1000);
  const F = (o = {}) => ({ id: 'flow:heqk:3:77', ts: now - 40, src_ip: '10.99.0.7', src_port: 51000, dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp', conn_state: 'active', orig_bytes: 900, resp_bytes: 5000, ...o });
  const D = (n, o = {}) => ({ id: `det:heqk:${n}`, ts: now - 30, rule_id: 1200116, rule_msg: 'Beaconing (PASS, observe)', category: 'beaconing', severity: 3, mitre: 'T1071', src_ip: '10.99.0.7', dst_ip: '203.0.113.9', dst_port: 443, confidence: 0.5, ...o });
  const scan = (n, o = {}) => D(n, { rule_id: 1200113, rule_msg: 'Port scan (DROP, framedrop)', category: 'port_scan', severity: 2, src_ip: '10.99.0.8', dst_port: 22, ...o });
  const INC = 'inc:heqk:10.99.0.8';
  let flows = [], dets = [], down = [], related = ['det:heqk:7'], size = 1, gone = false, v6 = false, health = {};
  await page.addInitScript(() => { window.streams = 0; window.EventSource = class extends EventTarget { static CLOSED = 2; readyState = 1; constructor() { super(); window.streams += 1; } close() {} }; });
  const incident = () => ({ id: INC, ts: now, title: 'Scan', device_ip: v6 ? '248.1.2.3' : '10.99.0.8', priority: 'HIGH', status: 'open', threat_score: 1, explanation: { why: 'x', confidence: 0.9, evidence: size, model: null, related_events: related },
    attack_path: { incident: INC, node_count: 2, edge_count: 1, nodes: [{ id: 'ip:10.99.0.8', type: 'Device', label: v6 ? '248.1.2.3' : '10.99.0.8' }, { id: 'rule:1200113', type: 'Threat', label: 'Port scan' }], edges: [{ src: 'rule:1200113', type: 'detected_on', dst: 'ip:10.99.0.8' }] } });
  await page.route('**/api/**', (r) => {
    const u = new URL(r.request().url()), p = u.pathname;
    if (p === '/api/health') return health ? r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'], ...health })) : r.fulfill(json({}, 503));
    if (down.includes(p)) return r.fulfill(json({}, 503));
    if (p === '/api/flows') return r.fulfill(json({ flows, count: flows.length }));
    if (p === '/api/detections') return r.fulfill(json({ detections: dets, count: dets.length }));
    if (p === '/api/devices') return r.fulfill(json({ count: 1, devices: [{ id: 'd1', ip: '10.99.0.7', mac: null, first_seen: now - 900, last_seen: now, hostname: 'laptop' }] }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 1, incidents: [incident()] }));
    if (p === `/api/incidents/${encodeURIComponent(INC)}` && !gone) return r.fulfill(json(incident()));
    if (p === '/api/network') return r.fulfill(json({ available: true, lan: { ip: '10.99.0.1', prefix: 24, cidr: '10.99.0.0/24' } }));
    if (p === '/api/evidence/graph') { const n = u.searchParams.get('node'); return n.startsWith('conn:') ? r.fulfill(json({ error: 'no such node' }, 404))
      : r.fulfill(json({ node: n, incident: n, node_count: 3, edge_count: 2, nodes: [{ id: 'ip:10.99.0.8', type: 'Device', label: '10.99.0.8' }, { id: 'conn:203.0.113.9:22', type: 'Connection', label: '203.0.113.9:22' }, { id: 'rule:1200113', type: 'Threat', label: 'Port scan' }],
        edges: [{ src: 'ip:10.99.0.8', type: 'connected_to', dst: 'conn:203.0.113.9:22' }, { src: 'rule:1200113', type: 'detected_on', dst: 'ip:10.99.0.8' }] })); }
    return r.fulfill(json({}, 404));
  });
  const poll = async () => { await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange'))); await page.waitForTimeout(500); };

  t.at = 'history: a detection and its connection';
  dets = [D(5)];
  await go('/investigate/trace/?id=det:heqk:5', 1800);
  ok(await page.evaluate(() => window.streams) === 1, 'one page holds one live stream to the device');
  ok(/What happened next/.test(await details()) && /No other detection and no connection matches this one/.test(await main()), 'passed detection: the end is not seen, and the page does not say that no detection matches');
  flows = [F()]; await poll();
  ok(await vis(node('203.0.113.9')) && /Destination/i.test(await details()), 'its connection shows up: the choice goes on to the box where the path ends now');
  ok(/Connection to 203\.0\.113\.9:443/.test(await text('section[aria-label="Related"]')), 'its connection is offered as related');
  flows = []; await poll();
  ok(await vis(node('203.0.113.9')) && !(await vis(node('What happened next'))), 'its connection ends: the path stays');
  await page.click('.js:has-text("probably")'); await page.waitForTimeout(100);
  ok(/has ended/.test(await details()) && /Inferred/.test(await details()), 'and the step says that the connection has ended');

  t.at = 'history: the device restarts';
  dets = [D(5, { ts: now - 9000, rule_id: 1200118, rule_msg: 'Large upload (PASS, observe)', src_ip: '10.99.0.12' }), D(1)]; await poll();
  ok(/Beaconing/.test(await text('.tr-title')) && /id=det%3Aheqk%3A1&at=/.test(page.url()), 'the same detection is found under its new number, also in the address of the page');
  dets = [D(1, { ts: now - 9000, rule_id: 1200118, rule_msg: 'Large upload (PASS, observe)', src_ip: '10.99.0.12' })]; await poll();
  ok(/Beaconing/.test(await text('.tr-title')) && /no longer lists this/.test(await text('.tr-head')), 'another record under its number: what was shown stays, as history');
  await go(`/investigate/trace/?id=det:heqk:1&at=${now - 30}`, 1800);
  ok(await vis(page.locator('text=no longer in the device\'s list')) && !(await page.locator('.jn').count()), 'a saved link opens nothing in place of a detection that is gone');

  t.at = 'history: times';
  const day = new Date((now - 3 * 86400) * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
  dets = [D(5, { ts: now - 3 * 86400 })];
  await go('/investigate/trace/', 1800);
  ok((await text('.tr-time')).includes(day), 'list: a detection of another day carries its date');
  down = ['/api/detections'];
  await page.click('.tr-open'); await page.waitForTimeout(1100); const before = Math.floor(Date.now() / 1000); await poll();
  ok(/Not updated since/.test(await text('.tr-head')), 'the detections do not answer: said on a detection\'s trace');
  const clock = (/(\d\d):(\d\d):(\d\d)/.exec(await text('.tr-head')) ?? []).slice(1).map(Number), b = new Date(before * 1000);
  ok(clock.length === 3 && (b.getHours() * 3600 + b.getMinutes() * 60 + b.getSeconds() - (clock[0] * 3600 + clock[1] * 60 + clock[2]) + 86400) % 86400 >= 1, 'with the time of the last answer about detections, not about connections');
  down = [];

  t.at = 'history: an incident';
  dets = [scan(7)]; related = ['det:heqk:7']; size = 1; flows = [F(), F({ id: 'flow:heqk:4:9', dst_port: 8443 })];
  await go(`/investigate/trace/?incident=${encodeURIComponent(INC)}`, 2000);
  ok(/Blocked here/.test(await text('.tr-facts')), 'incident: opens its newest detection');
  await page.click('.jn--blocked'); await page.click('button:has-text("Other traffic to this address")'); await page.waitForTimeout(200);
  ok(await rows() === 3 && await vis(page.locator('text=Only traffic to 203.0.113.9.')), 'a blocked detection leads to the other traffic to that address, on every port');
  await go(`/investigate/trace/?incident=${encodeURIComponent(INC)}`, 2000);
  await page.click('.tr-pick > summary'); await page.waitForTimeout(100);
  ok(await rows() === 1 && !/names the newest/.test(await main()), 'incident: only its own detections');
  dets = [scan(9, { ts: now - 2 }), scan(8, { ts: now - 5 }), scan(7)]; related = ['det:heqk:9', 'det:heqk:8']; size = 3; await poll(); await page.waitForTimeout(200);
  ok(await rows() === 2 && /names the newest 2 of 3/.test(await main()), 'incident: new detections join, and it says that the device names only some');
  await shot('incident-grows', true);
  await page.click('button:has-text("Show everything of this device")'); await page.waitForTimeout(100);
  ok(await rows() === 3, 'incident: all of the device\'s detections on request');
  gone = true;
  await go(`/investigate/trace/?incident=${encodeURIComponent(INC)}`, 2000);
  ok(await vis(page.locator('text=no longer has this incident')), 'an incident that is gone: said');
  await page.click('.tr-filters button:has-text("Clear")'); await page.fill('.tr-filters input', 'zzz'); await page.waitForTimeout(100);
  ok(await vis(page.locator('text=Nothing matches these filters')) && !/no longer has this incident/.test(await main()), 'and no longer said once its filter is cleared');
  gone = false;

  t.at = 'history: sources without an address';
  flows = [];
  dets = [D(5, { src_ip: '243.17.4.9', dst_ip: '', dst_port: 0 }), D(4, { src_ip: '248.1.2.3', src_device: '02:00:00:00:00:01' }), D(3, { src_ip: '', dst_ip: '', dst_port: 0, rule_id: 1200149, rule_msg: 'Many files replaced (PASS, observe)' })];
  await go('/investigate/trace/', 1800);
  ok(await rows() === 2 && /IPv6 source no\. \d+/.test(await main()) && /Device 02:00:00:00:00:01/.test(await main()) && !/243\.17\.4\.9|248\.1\.2\.3/.test(await main()), 'IPv6 sources: named as such, never with an address nobody has');
  await page.click('.tr-open >> nth=0'); await page.waitForTimeout(200); await page.locator('.jn').first().click();
  ok(!/243\.17\.4\.9|248\.1\.2\.3/.test(await main()) && /Not reported by this device/.test(await details()), 'IPv6 source: the trace says that its address is not reported');
  dets = [dets[2]];
  await go('/investigate/trace/', 1800);
  ok(!/nothing was detected/.test(await main()) && /no detection names an address/.test(await main()) && await vis(page.locator('a:has-text("See it in Detect")')), 'a detection without a source is counted, with the way to it');
  dets = [D(4, { src_ip: '248.1.2.3', src_device: '02:00:00:00:00:01' })];
  await go('/detect/feed', 1500);
  ok(/Device 02:00:00:00:00:01/.test(await main()) && !/248\.1\.2\.3/.test(await main()) && await vis(page.locator('a:has-text("Follow the packet")')), 'Detect: the same, and it leads to the trace');

  t.at = 'history: a cut list';
  health = { hosts_active: 1, detections: 256, detections_cap: 256 };
  await go('/investigate/trace/', 1800);
  ok(/keeps 256 detections and sent the newest 1/.test(await main()), 'a list the device cut short is said to be short');
  await go('/investigate/trace/?id=det:heqk:77', 1800);
  ok(/It keeps 256, so it may still have it/.test(await main()) && !/no longer in the device's list/.test(await main()), 'and a link to a detection that was not sent does not call it gone');
  health = {};

  t.at = 'history: how items are linked';
  dets = [scan(7)]; related = ['det:heqk:7']; size = 1;
  await go(`/investigate/incident/?id=${encodeURIComponent(INC)}`, 1800);
  await page.click('.tab:has-text("Graph")'); await page.waitForTimeout(150);
  ok(/Port scan fired on 10\.99\.0\.8/.test(await text('[data-link]')), 'incident: its graph says how the items are linked');
  v6 = true;
  await go(`/investigate/incident/?id=${encodeURIComponent(INC)}`, 1800);
  await page.click('.tab:has-text("Graph")'); await page.waitForTimeout(150);
  ok(/IPv6-only device no\. \d+/.test(await text('[data-link]')) && !/248\.1\.2\.3/.test(await main()), 'incident of an IPv6-only device: no address nobody has, in its graph either');
  v6 = false;
  await go('/investigate/queue', 2200);
  const chip = page.locator('a.inv-node-chip');
  ok(await seen(chip, 4000) && await chip.first().getAttribute('href') === '/investigate/trace?dst=203.0.113.9%3A22', 'graph explorer: a connection opens its traffic, not an error');

  t.at = 'history: demo';
  await go('/investigate/trace/?demo=blocked', 1500);
  ok(/Blocked here/.test(await text('.tr-facts')) && !(await page.locator('a:has-text("Open incident")').count()), 'demo on a device: no link to an incident that exists nowhere');
  health = null;
  await go('/investigate/trace/?id=det:heqk:7', 5500);
  ok(await vis(page.locator('text=the trace det:heqk:7 cannot be shown')) && /DEMO DATA/.test(await main()), 'no device answers: said that the demo journey is not what was asked for');
  health = {};
}
