// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A device's name beside its address in the incident queue, on the timeline, on Home and in Observe's detections
// (InvestigateApp.tsx, store/story.ts, ObserveApp.tsx, store/deviceNames.ts; docs/design/follow-the-packet.md).
// Detect, the incident page and the trace page name a record after a device by one rule: only when that device had the address
// then. The lists that lead to them now use the same rule, so one record has one name wherever it is shown.
//  - the queue: the name when the lease covers the oldest detection of the incident, else the address; with fewer detections
//    held than the title counts a lease names nobody; a row that is no lease is read as before; the opened incident the same;
//  - the field of the queue finds an incident by the name that its row shows;
//  - the queue reads the device list once and the detections once, and again only when the queue has changed;
//  - the timeline and Home: the line of an incident and the line of a detection, each by the time of its own record;
//  - Observe: a detection since the lease began has the name, an older one the address; every request is a GET.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const text = async (loc) => (await loc.first().innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
  // `clock` is the device's time: the wall clock, and for Home the seconds since it started (its clock is not set yet).
  let clock = Math.floor(Date.now() / 1000);
  const det = (n, ago, ip, o = {}) => ({ id: `det:heqk:${n}`, ts: clock - ago, rule_id: 1200000 + n, rule_msg: `Telnet ${n}`, category: 'signature', severity: 3, mitre: 'T1046',
    src_ip: ip, dst_ip: '203.0.113.9', dst_port: 23, confidence: 0.9, ...o });
  // As heqk writes a lease row: these leases started ten minutes ago.
  const lease = (n, ip, name, o = {}) => ({ id: `dev-0200000000${n}`, ip, mac: `02:00:00:00:00:${n}`, first_seen: clock - 600, last_seen: clock, source: 'dhcp', active: true, ...name, ...o });
  // As heqk writes an incident of its list: every kept detection of one address, their number at the end of the title.
  const inc = (ip, n, ago) => ({ id: `inc:heqk:${ip}`, ts: clock - ago, title: `Telnet from ${ip} (${n} detections)`, device_ip: ip, priority: 'Medium', status: 'open', threat_score: 0.6 });
  let dets = [], devices = [], list = [];
  const world = () => {
    devices = [lease(51, '10.99.0.7', { hostname: 'laptop' }), lease(53, '10.99.0.9', { mdns_name: 'tablet' }), lease(56, '10.99.0.6', { hostname: 'camera' }),
      lease(52, '10.99.0.8', { label: 'printer' }, { source: 'arp', first_seen: clock - 60 })];
    // laptop: both since its lease. tablet: one from before its lease. camera: the device counts five, one is held.
    dets = [det(2, 20, '10.99.0.7'), det(6, 30, '10.99.0.6'), det(4, 40, '10.99.0.9'), det(5, 50, '10.99.0.8'), det(1, 300, '10.99.0.7'), det(3, 7200, '10.99.0.9')];
    list = [inc('10.99.0.7', 2, 20), inc('10.99.0.6', 5, 30), inc('10.99.0.9', 2, 40), inc('10.99.0.8', 4, 50)];
  };
  const asked = [];
  const reads = (path) => asked.filter((a) => a === `GET ${path}`).length;
  // The opened incident's proposal panel reads a device list of its own (limit 256), and its ATT&CK names a list of detections
  // (limit 500): the requests of the names are told apart by their limits.
  const DEVICES = '/api/devices?limit=200', DETECTIONS = '/api/detections?limit=256';
  await page.addInitScript(() => { window.EventSource = class extends EventTarget { static CLOSED = 2; readyState = 1; constructor() { super(); window.__stream = this; } close() {} }; });
  await page.route('**/api/**', (r) => {
    const u = new URL(r.request().url()), p = u.pathname;
    asked.push(`${r.request().method()} ${p}${p === '/api/detections' || p === '/api/devices' ? u.search : ''}`);
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
    if (p === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], denied: {} }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'c', next_seq: 1, max_ttl_s: 3600 }));
    if (p === '/api/detections') return r.fulfill(json({ count: dets.length, detections: dets }));
    if (p === '/api/devices') return r.fulfill(json({ count: devices.length, devices }));
    if (p === '/api/engines') return r.fulfill(json({ engines: [] }));
    if (p === '/api/incidents') return r.fulfill(json({ count: list.length, incidents: list }));
    if (p === '/api/actions') return r.fulfill(json({ active: [], audit: [] }));
    if (p === '/api/reports') return r.fulfill(json({ count: 0, reports: [] }));
    const d = p.match(/^\/api\/incidents\/([^/]+)(\/\w+)?$/), i = d && list.find((x) => x.id === decodeURIComponent(d[1]));
    if (!i) return r.fulfill(json({}, 404));
    if (d[2] === '/timeline') return r.fulfill(json({ incident: i.id, events: [] }));
    if (d[2]) return r.fulfill(json({ incident: i.id, found: true, process_count: 0, roots: [] }));
    const mine = dets.filter((x) => x.src_ip === i.device_ip);
    return r.fulfill(json({ ...i, explanation: { why: `Why ${i.device_ip}`, confidence: 0.9, evidence: Number(i.title.match(/\((\d+) /)[1]), model: null, related_events: mine.slice(0, 10).map((x) => x.id) },
      attack_path: { incident: i.id, node_count: 0, edge_count: 0, nodes: [], edges: [] } }));
  });
  const update = () => page.evaluate((data) => window.__stream.dispatchEvent(new MessageEvent('update', { data })), JSON.stringify({ detections: dets.slice(0, 5), incidents: [], qsecbit: [] }));

  t.at = 'names in lists: the incident queue';
  world();
  await go('/investigate/queue', 1500);
  const queue = page.locator('.inv-queue');
  const meta = (ip) => text(queue.locator('.inv-q-item', { hasText: `from ${ip} ` }).locator('.inv-q-meta'));
  await seen(queue.locator('.inv-q-item').nth(3), 8000);
  await seen(queue.locator('.inv-q-meta', { hasText: 'laptop' }), 5000);
  ok((await meta('10.99.0.7')).startsWith('laptop · 10.99.0.7 · '), `every detection since the lease began: the row has the device's name (“${await meta('10.99.0.7')}”)`);
  ok((await meta('10.99.0.9')).startsWith('10.99.0.9 · ') && !/tablet/.test(await text(queue)), `one detection from before the lease: the address alone (“${await meta('10.99.0.9')}”)`);
  ok((await meta('10.99.0.6')).startsWith('10.99.0.6 · ') && !/camera/.test(await text(queue)), `the title counts more detections than the page holds: a lease names nobody (“${await meta('10.99.0.6')}”)`);
  ok((await meta('10.99.0.8')).startsWith('printer · 10.99.0.8 · '), `a row that is no lease tells nothing about time, and is read as before (“${await meta('10.99.0.8')}”)`);
  const head = () => text(page.locator('.inv-headline .inv-id').first());
  ok(await seen(page.locator('.inv-headline .inv-id', { hasText: 'laptop · 10.99.0.7 · inc:heqk:10.99.0.7' }), 5000), `the opened incident has the same name (“${(await head()).slice(0, 60)}”)`);
  await queue.locator('.inv-q-item', { hasText: 'from 10.99.0.9 ' }).click();
  ok(await seen(page.locator('.inv-headline .inv-id', { hasText: 'inc:heqk:10.99.0.9' }), 5000) && (await head()).startsWith('10.99.0.9 · '), `and the one with a detection from before the lease has its address alone (“${(await head()).slice(0, 40)}”)`);
  const field = queue.locator('input');
  const found = async (word) => { await field.fill(word); await page.waitForTimeout(150); return (await queue.locator('.inv-q-item .inv-q-title').allTextContents()).map((x) => x.match(/10\.99\.0\.(\d+)/)?.[1]).join(); };
  ok(await found('LAPTOP') === '7' && await found('tablet') === '' && await found('') === '7,6,9,8', 'the field finds an incident by the name that its row shows, and by no name that it does not show');
  ok(reads(DEVICES) === 1 && reads(DETECTIONS) === 1, `the queue reads the device list once and the detections once (${reads(DEVICES)}, ${reads(DETECTIONS)})`);
  if (t.shot) await t.shot('queue', false);

  t.at = 'names in lists: the queue has changed';
  // The laptop raises another detection: the device counts three, and says on its stream that something is new.
  dets = [det(7, 0, '10.99.0.7'), ...dets];
  list = [inc('10.99.0.7', 3, 0), ...list.slice(1)];
  await update();
  ok(await seen(queue.locator('.inv-q-title', { hasText: '(3 detections)' }), 8000) && await seen(queue.locator('.inv-q-item', { hasText: '(3 detections)' }).locator('.inv-q-meta', { hasText: 'laptop · 10.99.0.7' }), 5000),
    'a new detection of the incident: the row keeps the name');
  ok(reads(DETECTIONS) === 2 && reads(DEVICES) === 2, `the detections and the device list were read again, once each (${reads(DETECTIONS)}, ${reads(DEVICES)})`);
  // The stream speaks again and nothing has changed. The queue is read again after its own wait of five seconds.
  const quiet = [reads(DETECTIONS), reads(DEVICES), reads('/api/incidents')];
  await update();
  for (let i = 0; i < 16 && reads('/api/incidents') === quiet[2]; i++) await page.waitForTimeout(500);
  await page.waitForTimeout(400);
  ok(reads('/api/incidents') > quiet[2] && reads(DETECTIONS) === quiet[0] && reads(DEVICES) === quiet[1], 'the queue read again with nothing new in it: neither the detections nor the device list is read again');

  t.at = 'names in lists: the timeline';
  world();
  await go('/observe/events', 1500);
  const rows = page.locator('.tl-item');
  const sub = (title) => text(rows.filter({ hasText: title }).locator('.l0-ev-sub'));
  await seen(rows.filter({ hasText: 'Telnet 2' }), 8000);
  await seen(rows.locator('.l0-ev-sub', { hasText: 'laptop' }).nth(1), 5000);
  ok((await sub('Telnet from 10.99.0.7 ')).startsWith('laptop · 10.99.0.7 · Medium priority'), `the line of an incident has the device's name (“${await sub('Telnet from 10.99.0.7 ')}”)`);
  ok((await sub('Telnet from 10.99.0.9 ')).startsWith('10.99.0.9 · Medium priority') && (await sub('Telnet from 10.99.0.6 ')).startsWith('10.99.0.6 · '), 'an incident with an older detection, and one with detections that the page does not hold: the address alone');
  ok((await sub('Telnet 2')).startsWith('laptop · 10.99.0.7 → 203.0.113.9:23') && (await sub('Telnet 4')).startsWith('tablet · 10.99.0.9 → '), `the line of a detection since the lease began has the name (“${await sub('Telnet 2')}”)`);
  ok((await sub('Telnet 3')).startsWith('10.99.0.9 → 203.0.113.9:23'), `the line of a detection from before the lease has the address alone (“${await sub('Telnet 3')}”)`);
  await page.getByLabel('Find an event', { exact: true }).fill('tablet');
  await page.waitForTimeout(200);
  ok((await rows.locator('.l0-ev-title').allTextContents()).join() === 'Telnet 4,New device joined', `the field of the timeline finds the events of a device by its name (${(await rows.locator('.l0-ev-title').allTextContents()).join()})`);
  if (t.shot) await t.shot('timeline', false);

  t.at = 'names in lists: Home';
  // A device whose clock is not set counts from its start, and Home shows all of that as today.
  const wall = clock;
  clock = 20000;
  world();
  await go('/', 1500);
  await page.locator('button', { hasText: 'What happened today' }).click();
  const today = page.locator('.l0-evlist .l0-ev');
  await seen(today.filter({ hasText: 'Telnet 2' }), 8000);
  await seen(today.locator('.l0-ev-sub', { hasText: 'laptop' }).nth(1), 5000);
  const todaySub = (title) => text(today.filter({ hasText: title }).locator('.l0-ev-sub'));
  ok((await todaySub('Telnet 2')) === 'Security · laptop · 10.99.0.7 → 203.0.113.9:23' && (await todaySub('Telnet from 10.99.0.7 ')).startsWith('Security · laptop · 10.99.0.7 · '),
    `Home: a detection and an incident have the device's name (“${await todaySub('Telnet 2')}”)`);
  ok((await todaySub('Telnet from 10.99.0.9 ')).startsWith('Security · 10.99.0.9 · '), 'Home: an incident with a detection from before the lease has the address alone');
  clock = wall;

  t.at = 'names in lists: Observe';
  world();
  await go('/observe/live', 1500);
  const entity = (title) => text(page.locator('tbody tr', { hasText: title }).locator('td').nth(2));
  await seen(page.locator('tbody tr', { hasText: 'Telnet 2' }), 8000);
  await seen(page.locator('tbody td', { hasText: 'laptop · 10.99.0.7' }), 5000);
  ok(await entity('Telnet 2') === 'laptop · 10.99.0.7' && await entity('Telnet 5') === 'printer · 10.99.0.8', `Observe: a detection since the lease began has the name (“${await entity('Telnet 2')}”)`);
  ok(await entity('Telnet 3') === '10.99.0.9', `Observe: a detection from before the lease has the address alone (“${await entity('Telnet 3')}”)`);
  await page.locator('input[type=search], input[placeholder]').first().fill('laptop');
  await page.waitForTimeout(200);
  ok(await vis(page.locator('tbody tr', { hasText: 'Telnet 2' })) && !(await vis(page.locator('tbody tr', { hasText: 'Telnet 3' }))), 'Observe: its field finds a detection by the device\'s name');

  const writes = asked.filter((a) => !a.startsWith('GET '));
  ok(writes.length === 0, `every request is a GET (${writes.join(', ') || 'none else'})`);
}
