// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A device's name beside its address on Detect and on the incident page (DetectApp.tsx, IncidentApp.tsx,
// store/deviceNames.ts; docs/design/follow-the-packet.md). The trace page has named a record after a device since its
// eighteenth pass, by one rule: only when that device had the address then. The two pages that lead to it now use the same rule.
// heqk lists the detections of before a restart again and gives the addresses out anew (mcstate.rs, dhcpd.rs), and it makes one
// incident of every detection it keeps from one address, with the time of the newest (render_incident).
//  - Detect: a detection since the lease began has "name · address"; an older one, and a source on the internet, the address;
//  - a name is text, never markup; a device that uses IPv6 only is said as before;
//  - a device that joined after the page was opened gets its name with the next detection, also when that is the first one the
//    page shows, and the list is not read for each;
//  - the incident page: the name only when the lease covers the oldest detection of the incident, else the address and why;
//  - with fewer detections held than the device counts, a lease names nobody and nothing is said about a new lease;
//  - a heqk incident's time is called what it is, the newest detection's; every request is a GET.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const text = async (loc) => (await loc.first().innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
  const now = Math.floor(Date.now() / 1000);
  const det = (n, ago, o = {}) => ({ id: `det:heqk:${n}`, ts: now - ago, rule_id: 1200002, rule_msg: `Telnet ${n}`, category: 'signature', severity: 3, mitre: 'T1046',
    src_ip: '10.99.0.7', dst_ip: '203.0.113.9', dst_port: 23, confidence: 0.9, ...o });
  // As heqk writes a lease row: these leases started ten minutes ago.
  const lease = (n, ip, name) => ({ id: `dev-0200000000${n}`, ip, mac: `02:00:00:00:00:${n}`, first_seen: now - 600, last_seen: now, source: 'dhcp', active: true, ...name });
  const LAPTOP = lease(51, '10.99.0.7', { hostname: 'laptop' }), MARKUP = lease(52, '10.99.0.8', { hostname: 'host-8', label: '<img src=x>' }), TABLET = lease(53, '10.99.0.9', { mdns_name: 'tablet' });
  const ID = 'inc:heqk:10.99.0.7';
  let dets = [], devices = [], evidence = 0, devicesStatus = 200;
  const asked = [];
  const reads = (path) => asked.filter((a) => a === `GET ${path}`).length;
  await page.addInitScript(() => { window.EventSource = class extends EventTarget { static CLOSED = 2; readyState = 1; constructor() { super(); window.__stream = this; } close() {} }; });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    asked.push(`${r.request().method()} ${p}`);
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
    if (p === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], denied: {} }));
    if (p === '/api/detections') return r.fulfill(json({ count: dets.length, detections: dets }));
    if (p === '/api/devices') return r.fulfill(devicesStatus === 200 ? json({ count: devices.length, devices }) : json({}, devicesStatus));
    if (p === '/api/engines') return r.fulfill(json({ engines: [] }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 0, incidents: [] }));
    if (p === `/api/incidents/${encodeURIComponent(ID)}` || p === `/api/incidents/${ID}`) {
      // As heqk writes it: the newest ten detections of the address by name, all of them by number, and the newest one's time.
      const mine = dets.filter((d) => d.src_ip === '10.99.0.7');
      return r.fulfill(json({ id: ID, ts: mine[0].ts, title: `Telnet from 10.99.0.7 (${evidence} detections)`, device_ip: '10.99.0.7', priority: 'Medium', status: 'open', threat_score: 0.6,
        explanation: { why: 'Rule match.', confidence: 0.9, evidence, model: null, related_events: mine.slice(0, 10).map((d) => d.id) },
        attack_path: { incident: ID, node_count: 0, edge_count: 0, nodes: [], edges: [] } }));
    }
    return r.fulfill(json({}, 404));
  });
  const card = (n) => page.locator('[aria-label="Detections"] article', { hasText: `Telnet ${n}` });
  const line = (n) => text(card(n).locator('.pcard-note'));

  t.at = 'names: Detect';
  dets = [det(5, 30, { src_ip: '248.0.0.3', src_device: '02:00:00:00:00:77' }), det(4, 40, { src_ip: '10.99.0.8' }), det(3, 50, { src_ip: '198.51.100.1' }), det(2, 60), det(1, 7200)];
  devices = [LAPTOP, MARKUP];
  await go('/detect/feed', 1800);
  await seen(card(2), 5000);
  ok((await line(2)).startsWith('laptop · 10.99.0.7 → 203.0.113.9:23'), `a detection since the lease began: the name beside the address (“${await line(2)}”)`);
  ok((await line(1)).startsWith('10.99.0.7 → 203.0.113.9:23'), `a detection from before the lease: the address alone, not the device that has it now (“${await line(1)}”)`);
  ok((await line(3)).startsWith('198.51.100.1 → '), 'a source on the internet: its address');
  ok((await line(4)).startsWith('<img src=x> · 10.99.0.8 → ') && (await page.locator('[aria-label="Detections"] img').count()) === 0, `the owner's name for a device is text, never markup (“${await line(4)}”)`);
  ok((await line(5)).startsWith('Device 02:00:00:00:00:77 → '), 'a device that uses IPv6 only is said as before');
  ok(reads('/api/devices') === 1, `the device list is read once when the page opens (${reads('/api/devices')})`);
  if (t.shot) await t.shot('detect', true);

  t.at = 'names: a device that joined later';
  // A tablet joins and raises a detection: the stream names it, as heqk does with its newest five.
  const arrive = async (n, o) => {
    dets = [det(n, 0, o), ...dets];
    await page.evaluate((data) => window.__stream.dispatchEvent(new MessageEvent('update', { data })), JSON.stringify({ detections: dets.slice(0, 5), incidents: [], qsecbit: [] }));
    return seen(card(n), 5000);
  };
  devices = [LAPTOP, MARKUP, { ...TABLET, first_seen: now - 5 }];
  await arrive(6, { src_ip: '10.99.0.9' });
  ok(await seen(card(6).locator('text=tablet · 10.99.0.9'), 5000) && reads('/api/devices') === 2, `a device that joined after the page was opened has its name with its first detection (${reads('/api/devices')} readings)`);
  await arrive(7, { src_ip: '10.99.0.9' });
  await arrive(8, { src_ip: '10.99.0.9' });
  await page.waitForTimeout(600);
  ok(reads('/api/devices') === 2 && (await line(8)).startsWith('tablet · 10.99.0.9'), `the list is not read again for each detection that follows (${reads('/api/devices')} readings)`);

  t.at = 'names: the first detection of an empty list';
  dets = []; devices = [LAPTOP];
  const before = reads('/api/devices');
  await go('/detect/feed', 1800);
  await seen(page.locator('text=No detections match'), 5000);
  devices = [LAPTOP, { ...TABLET, first_seen: now - 5 }];
  await arrive(9, { src_ip: '10.99.0.9' });
  ok(await seen(card(9).locator('text=tablet · 10.99.0.9'), 5000) && reads('/api/devices') - before === 2, `a page opened with no detections: the device of the first one has its name (${reads('/api/devices') - before} readings)`);
  dets = [det(5, 30, { src_ip: '248.0.0.3', src_device: '02:00:00:00:00:77' }), det(2, 60), det(1, 7200)];

  t.at = 'names: the device list lost';
  devicesStatus = 503;
  await go('/detect/feed', 1800);
  await seen(card(2), 5000);
  ok((await line(2)).startsWith('10.99.0.7 → 203.0.113.9:23') && await vis(card(1)), 'the device list does not answer: the cards stand with their addresses');
  devicesStatus = 200;

  t.at = 'names: the incident';
  const open = async () => { await go(`/investigate/incident/?id=${encodeURIComponent(ID)}`, 1800); await seen(page.locator('.pro-sub', { hasText: 'related detection' }), 5000); };
  const head = () => text(page.locator('.pro-sub'));
  const asset = () => text(page.locator('[aria-label="Case"] .prow', { hasText: 'Asset' }));
  const note = page.locator('[data-new-lease]');
  devices = [LAPTOP];
  dets = [det(3, 60), det(2, 300)]; evidence = 2;
  await open();
  ok((await head()).startsWith('laptop · 10.99.0.7 · 2 related detections') && /Asset\s*laptop · 10\.99\.0\.7/.test(await asset()), `every detection since the lease began: the incident has the device's name (“${await head()}”, “${await asset()}”)`);
  ok(!(await vis(note)), 'and nothing is said about a new lease');
  ok(/newest detection at \d\d:\d\d/.test(await head()) && !/opened/.test(await head()), 'the time of a heqk incident is called the newest detection\'s, not when it was opened');
  if (t.shot) await t.shot('incident-named', false);

  dets = [det(3, 60), det(2, 300), det(1, 7200)]; evidence = 3;
  await open();
  ok((await head()).startsWith('10.99.0.7 · 3 related detections') && /Asset\s*10\.99\.0\.7/.test(await asset()) && !/laptop/.test(await head() + await asset()), `one detection from before the lease: the address alone (“${await head()}”)`);
  ok(await vis(note) && /Whether all of these were one device is not known: the address got a new lease after the oldest of them\./.test(await text(note)), 'and the page says why');
  if (t.shot) await t.shot('incident-new-lease', false);

  dets = [det(3, 60), det(2, 300)]; evidence = 5;
  await open();
  ok((await head()).startsWith('10.99.0.7 · 2 related detections') && !/laptop/.test(await asset()) && !(await vis(note)), 'the device counts more detections than the page holds: no name, and no new lease is claimed');

  devices = [{ ...LAPTOP, source: 'arp', label: 'printer' }];
  dets = [det(3, 60), det(1, 7200)]; evidence = 2;
  await open();
  ok((await head()).startsWith('printer · 10.99.0.7') && !(await vis(note)), 'a row that is no lease tells nothing about time, and is read as before');

  const writes = asked.filter((a) => !a.startsWith('GET '));
  ok(writes.length === 0, `every request is a GET (${writes.join(', ') || 'none else'})`);
}
