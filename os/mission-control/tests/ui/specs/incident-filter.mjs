// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Investigate, the incident queue: a button for each priority that is there, and one field.
//  - the buttons say how many, `aria-pressed` says which one is on; the field looks in the title and the address;
//  - both together; nothing left is not the same as no incident at all;
//  - the open incident stays open when its row is hidden; a new incident keeps the filter, the text and the focus;
//  - filtering asks the device nothing.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000);
  const inc = (n, priority, title, ago) => ({ id: `inc:heqk:10.66.0.${n}`, ts: now - ago, title, device_ip: `10.66.0.${n}`, priority, status: 'open', threat_score: 0.6 });
  let list = [inc(7, 'High', 'Port scan', 60), inc(8, 'Medium', 'Regular beacon', 120), inc(9, 'High', 'Regular beacon', 180)];
  const calls = [];
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p !== '/api/health' && p !== '/api/stream') calls.push(p);
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'c', next_seq: 1, max_ttl_s: 3600 }));
    if (p === '/api/stream') return r.fulfill({ status: 200, contentType: 'text/event-stream', body: 'retry: 2500\n\nevent: update\ndata: {"detections":[],"incidents":[],"qsecbit":[]}\n\n' });
    if (p === '/api/incidents') return r.fulfill(json({ count: list.length, incidents: list }));
    if (p === '/api/actions') return r.fulfill(json({ active: [], audit: [] }));
    if (p === '/api/reports') return r.fulfill(json({ count: 0, reports: [] }));
    const d = p.match(/^\/api\/incidents\/([^/]+)(\/\w+)?$/), i = d && list.find((x) => x.id === decodeURIComponent(d[1]));
    if (!i) return r.fulfill(json({}, 404));
    if (d[2] === '/timeline') return r.fulfill(json({ incident: i.id, events: [] }));
    if (d[2]) return r.fulfill(json({ incident: i.id, found: true, process_count: 0, roots: [] }));
    return r.fulfill(json({ ...i, explanation: { why: `Why ${i.device_ip}`, confidence: 0.9, evidence: 1, model: null, related_events: [] }, attack_path: { incident: i.id, node_count: 0, edge_count: 0, nodes: [], edges: [] } }));
  });
  await go('/investigate/queue', 1200);
  const queue = page.locator('.inv-queue'), field = queue.locator('input'), chips = queue.locator('button[aria-pressed]');
  const chip = (name) => chips.filter({ hasText: new RegExp(`^\\s*${name}\\b`, 'i') });
  const shown = async () => { await page.waitForTimeout(150); return (await queue.locator('.inv-q-item .inv-q-meta').allTextContents()).map((x) => x.match(/10\.66\.0\.(\d+)/)?.[1]).join(); };
  ok(await seen(queue.locator('.inv-q-item').nth(2), 8000) && await shown() === '7,8,9' && await field.count() === 1, 'three incidents and one field');
  ok(await field.evaluate((e) => [...(e.labels ?? [])].some((l) => l.innerText.trim().length > 2)), 'the field has a label that can be read');
  ok(await chips.count() === 3 && /\b2\b/.test(await chip('High').textContent()) && /\b1\b/.test(await chip('Medium').textContent()), 'All, High 2 and Medium 1, and no button for a priority that is not there');
  const on = async () => (await chips.evaluateAll((l) => l.filter((e) => e.getAttribute('aria-pressed') === 'true').map((e) => e.textContent.trim().split(/\W/)[0].toLowerCase()))).join();
  ok(await on() === 'all', 'at first "All" is on');
  ok(await seen(page.locator('text=Why 10.66.0.7').first(), 5000), 'the newest incident is open');
  const before = calls.filter((p) => p !== '/api/incidents').length;
  await chip('Medium').click();
  ok(await shown() === '8' && await on() === 'medium', 'one priority: only its incidents, and the button is on');
  ok(await vis(page.locator('text=Why 10.66.0.7')), 'the open incident stays open when its row is hidden');
  await chip('High').click();
  const find = async (text) => { await field.fill(text); return shown(); };
  ok(await find('BEACON') === '9', 'the priority and the title together, in capitals too');
  await chip('All').click();
  ok(await shown() === '8,9' && await find(' 66.0.8 ') === '8', 'by the address, also with a space that came along when it was pasted');
  ok(await find('nothing-like-this') === '' && await vis(queue.locator('text=No incident matches.')) && !(await vis(queue.locator('text=No incidents yet'))), 'nothing left: said, and not as a device without incidents');
  ok(calls.filter((p) => p !== '/api/incidents').length === before, 'filtering asks the device nothing');
  await chip('High').click(); await find('beacon'); await field.focus();
  list = [inc(6, 'High', 'Regular beacon', 5), ...list];
  let now2 = ''; for (let i = 0; i < 30 && now2 !== '6,9'; i++) { await page.waitForTimeout(500); now2 = await shown(); }
  ok(now2 === '6,9' && await field.inputValue() === 'beacon' && await on() === 'high' && /\b3\b/.test(await chip('High').textContent()), 'a new incident: found by the same filter, and the number on the button follows');
  ok(await field.evaluate((e) => document.activeElement === e) && await vis(page.locator('text=Why 10.66.0.7')), 'the focus stays in the field, and the open incident stays open');
  await page.setViewportSize({ width: 390, height: 844 }); await page.waitForTimeout(200);
  ok(await vis(field) && await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone: the field is there, and nothing to scroll sideways');
  await page.setViewportSize({ width: 1440, height: 900 });
  list = []; await go('/investigate/queue', 1500);
  ok(await vis(queue.locator('text=No incidents yet')) && !(await vis(queue.locator('text=No incident matches.'))), 'a device without incidents keeps its own sentence');
  await page.unroute('**/api/**');
}
