// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet" while the device's lists are full and change with every answer (TraceApp.tsx;
// docs/design/follow-the-packet.md, section 3.7): 256 connections, 256 detections, 200 devices.
//  - the list draws its newest 50 and says how many there are; a row that stays is moved, not drawn again;
//  - an open trace keeps its boxes and the operator's choice while its numbers change;
//  - the page does not grow, answer after answer, and every request is a GET.
// What an answer costs in time is measured by tests/ui/measure-trace.mjs and is not held here: a time limit
// fails on a busy machine. These checks hold why the cost is small, and they do not depend on the clock.
export default async function (t) {
  const { page, ok, go, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const text = async (sel) => (await page.locator(sel).first().innerText().catch(() => '')).replace(/\s+/g, ' ');
  const rows = page.locator('.tr-rows tbody tr');
  const step = (verb) => page.locator('.js', { has: page.locator('.js-verb', { hasText: new RegExp(`^${verb}$`) }) });
  const until = (f, a) => page.waitForFunction(f, a, { timeout: 15000 }).then(() => true, () => false);
  const size = () => page.evaluate(() => document.querySelectorAll('main *').length);

  // ── a device with full lists ───────────────────────────────────────────────────────────────────
  // With every step of the device all connections have carried more, 16 of them have ended with 16 new ones in
  // their rows, and 8 detections are new. Connection 0 never ends: it is the trace that is opened below.
  const now = Math.floor(Date.now() / 1000), DEVICES = 200, FLOWS = 256, DETS = 256;
  const ip = (i) => `10.99.${Math.floor(i / 250)}.${2 + (i % 250)}`;
  const gen = new Array(FLOWS).fill(0), asked = [], answers = { flows: 0, dets: 0 };
  let tick = 0, newest = 1000;
  const move = () => { tick++; newest += 8; for (let k = 0; k < 16; k++) gen[1 + ((tick * 16 + k) % (FLOWS - 1))]++; };
  const flows = () => Array.from({ length: FLOWS }, (_, i) => ({ id: `flow:heqk:${i}:${gen[i]}`, ts: now - 900 + i, src_ip: ip(i % DEVICES), src_port: 40000 + i,
    dst_ip: `203.0.113.${1 + (i % 200)}`, dst_port: i % 3 ? 443 : 53, proto: i % 3 ? 'tcp' : 'udp', conn_state: 'active', orig_bytes: 1024 * (1 + tick), resp_bytes: i % 5 ? 2048 * (1 + tick) : 0 }));
  const dets = () => Array.from({ length: DETS }, (_, k) => { const n = newest - k; return { id: `det:heqk:${n}`, ts: now - 300 + (n - 1000), rule_id: 1200113, rule_msg: 'Port scan (DROP, framedrop)',
    category: 'port_scan', severity: 2, mitre: 'T1046', src_ip: ip(n % DEVICES), dst_ip: '10.99.0.1', dst_port: n, confidence: 0.9 }; });
  await page.addInitScript(() => { window.EventSource = class extends EventTarget { static CLOSED = 2; readyState = 1; close() {} }; });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    asked.push(`${r.request().method()} ${p}`);
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'], hosts_active: DEVICES, detections: DETS, detections_cap: DETS }));
    if (p === '/api/flows') { answers.flows++; return r.fulfill(json({ flows: flows(), count: FLOWS })); }
    if (p === '/api/detections') { answers.dets++; return r.fulfill(json({ detections: dets(), count: DETS })); }
    if (p === '/api/devices') return r.fulfill(json({ count: DEVICES, devices: Array.from({ length: DEVICES }, (_, i) => ({ id: `d${i}`, ip: ip(i), mac: null, first_seen: now - 9000, last_seen: now, hostname: `device-${i}` })) }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 0, incidents: [] }));
    if (p === '/api/network') return r.fulfill(json({ available: true, wan: { up: true, mode: 'dhcp', ip: '192.0.2.44', gateway: '192.0.2.1', vlan: 0, clients: DEVICES }, lan: { ip: '10.99.0.1', prefix: 16, cidr: '10.99.0.0/16' } }));
    return r.fulfill(json({}, 404));
  });
  /** The device moves on by one step, and the page has asked for both lists since. The page's own timer may ask too: it gets the same. */
  const poll = async () => {
    move();
    const f = answers.flows, d = answers.dets;
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    for (let w = 0; w < 1500 && (answers.flows === f || answers.dets === d); w++) await page.waitForTimeout(10);
  };
  const first = () => rows.first().innerText().catch(() => '');
  /** The list shows the newest detection that the device has now. */
  const listed = () => until((port) => (document.querySelector('.tr-rows tbody tr')?.innerText ?? '').includes(`:${port} `), newest);

  t.at = 'full lists: the list';
  await go('/investigate/trace/', 300);
  await seen(rows.first());
  await poll(); await listed();
  const note = () => text('.tr-pick');
  ok(await rows.count() === 50 && /Showing the newest 50 of 512\./.test(await note()), `full lists: 50 rows are drawn of 512, and the page says so (${await rows.count()})`);
  ok((await first()).includes(`:${newest} `) && /The device lists at most 256 connections, so more can be open than are shown/.test(await note()), 'full lists: the newest comes first, and a full list of connections is said to be full');
  const start = await size();
  await rows.first().evaluate((e) => { e.dataset.kept = '1'; });
  await poll();
  ok(await until(() => document.querySelectorAll('.tr-rows tbody tr')[8]?.dataset.kept === '1') && await listed() && await rows.count() === 50, 'full lists: 8 new detections move a row that stays down by 8, and do not draw it again');
  for (let i = 0; i < 10; i++) await poll();
  ok(await listed() && await rows.count() === 50 && await size() === start && !(await page.locator('.tr-rows [data-kept]').count()), `full lists: after 10 more answers the list is as long and the page as large as before (${start}, ${await size()})`);

  t.at = 'full lists: a trace';
  await go('/investigate/trace/?id=flow:heqk:0:0', 300);
  await seen(page.locator('.tr-head'));
  await step('counted before sending').click();
  const details = () => text('section[aria-label="Details"]');
  /** The step tells what connection 0 has carried at the device's step now: 1 KB more with each. */
  const counted = () => until((kb) => (document.querySelector('section[aria-label="Details"]')?.innerText ?? '').includes(`counted ${kb}.0 KB from this connection`), 1 + tick);
  ok(await counted(), `full lists: a connection among 256 opens, and its step tells what was counted (${1 + tick}.0 KB)`);
  const boxes = await page.locator('.jn').count(), large = await size();
  await page.evaluate(() => { for (const e of document.querySelectorAll('.jn')) e.dataset.kept = '1'; });
  for (let i = 0; i < 10; i++) await poll();
  ok(await counted() && !(await details()).includes(`counted ${tick - 9}.0 KB`), `full lists: the open trace tells the new count after 10 answers (${1 + tick}.0 KB)`);
  ok(await page.locator('.jn[data-kept]').count() === boxes && await page.locator('.jn').count() === boxes && await step('counted before sending').getAttribute('aria-pressed') === 'true',
    'full lists: its boxes are the same ones after 10 answers, and the chosen step stays chosen');
  ok(await size() === large, `full lists: the page with the trace is as large as before (${large}, ${await size()})`);
  ok(asked.length > 60 && asked.every((a) => a.startsWith('GET ')), `read-only: every request is a GET (${asked.length})`);
}
