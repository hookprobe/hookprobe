// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// What "Follow the packet" costs the browser while the device's lists are full and change with every answer:
// 256 connections, 256 detections and 200 devices, all different each time. docs/design/follow-the-packet.md, section 5.
// Usage: node measure-trace.mjs <playwright node_modules> <dist> [processor slowed by, default 1] [answers, default 20]
// A record, not a gate: a time limit fails on a busy machine. What makes the cost small is held by the spec
// specs/follow-the-packet-full.mjs. The device is made up here, so this says nothing about what the answers cost a device.
import { createReadStream, existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const [pwDir, dist, slowArg, answersArg] = process.argv.slice(2);
const slow = Number(slowArg) || 1, answers = Number(answersArg) || 20, GROW = 400;
const { chromium } = await import(pathToFileURL(join(pwDir, 'playwright', 'index.mjs')).href);
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json', '.woff2': 'font/woff2' };
const srv = createServer((q, r) => {
  const path = decodeURIComponent(new URL(q.url, 'http://x').pathname), file = join(dist, path.endsWith('/') ? `${path}index.html` : path);
  if (!existsSync(file)) { r.writeHead(404); r.end(); return; }
  r.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream' }); createReadStream(file).pipe(r);
});
await new Promise((done) => srv.listen(0, '127.0.0.1', done));
const base = `http://127.0.0.1:${srv.address().port}`;
const browser = await chromium.launch();
const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
const now = Math.floor(Date.now() / 1000), DEVICES = 200, FLOWS = 256, DETS = 256;
const ip = (i) => `10.99.${Math.floor(i / 250)}.${2 + (i % 250)}`;

/** A page on a made-up device. With every answer of /api/flows all connections have carried more, 16 have ended
 *  with 16 new ones in their rows, and 8 detections are new. Connection 0 never ends: it is the trace that is opened. */
async function open(path, ready) {
  const gen = new Array(FLOWS).fill(0);
  let tick = 0, newest = 1000;
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'], hosts_active: DEVICES, detections: DETS, detections_cap: DETS }));
    if (p === '/api/flows') {
      const a = Array.from({ length: FLOWS }, (_, i) => ({ id: `flow:heqk:${i}:${gen[i]}`, ts: now - 900 + i, src_ip: ip(i % DEVICES), src_port: 40000 + i, dst_ip: `203.0.113.${1 + (i % 200)}`,
        dst_port: i % 3 ? 443 : 53, proto: i % 3 ? 'tcp' : 'udp', conn_state: 'active', orig_bytes: 1024 * (1 + tick) * (1 + (i % 7)), resp_bytes: i % 5 ? 2048 * (1 + tick) : 0 }));
      tick++; newest += 8; for (let k = 0; k < 16; k++) gen[1 + ((tick * 16 + k) % (FLOWS - 1))]++;
      return r.fulfill(json({ flows: a, count: FLOWS }));
    }
    if (p === '/api/detections') return r.fulfill(json({ count: DETS, detections: Array.from({ length: DETS }, (_, k) => { const n = newest - k; return { id: `det:heqk:${n}`, ts: now - 300 + (n - 1000) / 100,
      rule_id: 1200100 + (n % 9), rule_msg: n % 4 ? 'Beaconing (PASS, observe)' : 'Port scan (DROP, framedrop)', category: n % 4 ? 'beaconing' : 'port_scan', severity: 1 + (n % 3), mitre: 'T1046',
      src_ip: ip(n % DEVICES), dst_ip: `203.0.113.${1 + (n % 200)}`, dst_port: 443, confidence: 0.9 }; }) }));
    if (p === '/api/devices') return r.fulfill(json({ count: DEVICES, devices: Array.from({ length: DEVICES }, (_, i) => ({ id: `d${i}`, ip: ip(i), mac: null, first_seen: now - 9000, last_seen: now, hostname: `device-${i}` })) }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 0, incidents: [] }));
    if (p === '/api/network') return r.fulfill(json({ available: true, wan: { up: true, mode: 'dhcp', ip: '192.0.2.44', gateway: '192.0.2.1', vlan: 0, clients: DEVICES }, lan: { ip: '10.99.0.1', prefix: 16, cidr: '10.99.0.0/16' } }));
    return r.fulfill(json({}, 404));
  });
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('Performance.enable');
  if (slow > 1) await cdp.send('Emulation.setCPUThrottlingRate', { rate: slow });
  await page.addInitScript(() => {
    window.__long = []; window.__gap = 0;
    new PerformanceObserver((l) => { for (const e of l.getEntries()) window.__long.push(Math.round(e.duration)); }).observe({ type: 'longtask', buffered: true });
    let last = performance.now();
    const frame = (t) => { window.__gap = Math.max(window.__gap, t - last); last = t; requestAnimationFrame(frame); };
    requestAnimationFrame(frame);
  });
  const started = Date.now();
  await page.goto(base + path, { waitUntil: 'load' });
  await page.locator(ready).first().waitFor({ state: 'visible', timeout: 30000 });
  const shown = Date.now() - started;
  await page.waitForTimeout(600);
  const metrics = async () => Object.fromEntries((await cdp.send('Performance.getMetrics')).metrics.map((m) => [m.name, m.value]));
  /** One more answer of the device, asked for as the page does when it comes back into view, and `wait` ms to take it in. */
  const answer = async (wait) => {
    const before = tick;
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    for (let w = 0; w < 300 && tick === before; w++) await page.waitForTimeout(10);
    await page.waitForTimeout(wait);
  };
  return { ctx, cdp, page, errors, shown, metrics, answer };
}

const timed = async (page, act, ready) => { const t = Date.now(); await act(); await page.locator(ready).first().waitFor({ state: 'visible', timeout: 30000 }); return Date.now() - t; };
const VIEWS = [
  ['the list', '/investigate/trace/', '.tr-rows tbody tr', 'openARowMs', (page) => timed(page, () => page.locator('.tr-rows .tr-open').first().click(), '.tr-head')],
  ['one trace, playing back', '/investigate/trace/?id=flow:heqk:0:0', '.tr-head', 'chooseAStepMs', (page) => timed(page, () => page.locator('.jt-row').nth(1).click(), 'section[aria-label="Details"]')],
];

console.log(`measure-trace: ${FLOWS} connections, ${DETS} detections, ${DEVICES} devices; processor slowed x${slow}; ${answers} answers`);
for (const [name, path, ready, actName, act] of VIEWS) {
  const v = await open(path, ready);
  if (path.includes('?id=')) await v.page.locator('button:has-text("Play back")').first().click();
  await v.page.evaluate(() => { window.__long = []; window.__gap = 0; });
  const cost = [];
  for (let i = 0; i < answers; i++) {
    const a = await v.metrics();
    await v.answer(350);
    const b = await v.metrics();
    cost.push((b.TaskDuration - a.TaskDuration) * 1000);
  }
  const seen = await v.page.evaluate(() => ({ long: window.__long, gap: Math.round(window.__gap), rows: document.querySelectorAll('.tr-rows tbody tr').length, boxes: document.querySelectorAll('.jn').length }));
  console.log(JSON.stringify({ view: name, firstShownMs: v.shown, pageTimeForEachAnswerMs: { mean: +(cost.reduce((s, c) => s + c, 0) / cost.length).toFixed(1), most: +Math.max(...cost).toFixed(1) },
    tasksOver50Ms: seen.long, longestGapBetweenFramesMs: seen.gap, rowsDrawn: seen.rows, boxesDrawn: seen.boxes, [actName]: await act(v.page), pageErrors: v.errors }));
  await v.ctx.close();
}
// Does the page grow, and does it hold when answers come far faster than a device sends them (one in 10 s)?
// Memory after a forced collection, elements and listeners, every 100 answers; the answers follow each other at once.
for (const [name, path, ready] of VIEWS) {
  const v = await open(path, ready);
  const read = async () => { await v.cdp.send('HeapProfiler.collectGarbage'); await v.cdp.send('HeapProfiler.collectGarbage'); const m = await v.metrics(); return { memoryMB: +(m.JSHeapUsedSize / 1048576).toFixed(2), elements: m.Nodes, listeners: m.JSEventListeners }; };
  await v.page.evaluate(() => { window.__long = []; window.__gap = 0; });
  const out = [{ answers: 0, ...(await read()) }];
  for (let n = 100; n <= GROW; n += 100) { for (let i = 0; i < 100; i++) await v.answer(40); out.push({ answers: n, ...(await read()) }); }
  const seen = await v.page.evaluate(() => ({ long: window.__long, gap: Math.round(window.__gap) }));
  console.log(JSON.stringify({ view: name, growth: out, tasksOver50Ms: seen.long, longestGapBetweenFramesMs: seen.gap, pageErrors: v.errors }));
  await v.ctx.close();
}
await browser.close();
srv.close();
