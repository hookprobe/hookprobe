// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Detect: find a detection by a word.
//  - title, address, name of the device and number of the rule; capital letters make no difference;
//  - together with the severity; the numbers on its buttons stay those of all detections;
//  - no match is not good news; a new detection keeps the text and the focus; searching asks the device nothing.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000);
  const det = (n, rule, msg, severity, ip) => ({ id: `det:heqk:${n}`, ts: now - 600 + n, rule_id: rule, rule_msg: msg, category: 'scan', severity, mitre: 'T1046', src_ip: ip, dst_ip: '203.0.113.9', dst_port: 443, confidence: 0.8 });
  let list = [det(3, 1200113, 'Port scan', 2, '10.99.0.7'), det(2, 1200142, 'Regular beacon', 3, '10.99.0.8'), det(1, 1200142, 'Regular beacon', 2, '10.99.0.9')];
  let asked = 0;
  await page.addInitScript(() => { window.EventSource = class extends EventTarget { static CLOSED = 2; readyState = 1; constructor() { super(); window.__stream = this; } close() {} }; });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/detections') { asked++; return r.fulfill(json({ count: list.length, detections: list })); }
    if (p === '/api/engines') return r.fulfill(json({ engines: [] }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 0, incidents: [] }));
    if (p === '/api/devices') return r.fulfill(json({ count: 1, devices: [{ id: 'd1', ip: '10.99.0.8', mac: '02:00:00:00:00:08', first_seen: now - 9000, last_seen: now, source: 'dhcp', policy: 'full', active: true, label: 'Kitchen camera' }] }));
    return r.fulfill(json({}, 404));
  });
  await go('/detect/feed', 1200);
  const cards = page.locator('[aria-label="Detections"] article'), field = page.locator('main input[type="search"], main input[type="text"], main input:not([type])');
  const chip = (w) => page.locator('[aria-label="Severity"] button', { hasText: w });
  const shown = async () => { await page.waitForTimeout(150); return (await cards.evaluateAll((l) => l.map((e) => decodeURIComponent(e.querySelector('a[href*="det%3A"]')?.getAttribute('href') ?? '').match(/heqk:(\d+)/)?.[1]))).join(); };
  const find = async (w) => { await field.fill(w); return shown(); };
  ok(await seen(cards.nth(2), 8000) && await shown() === '3,2,1' && await field.count() === 1, 'three detections and one field');
  ok(await field.evaluate((e) => [...(e.labels ?? [])].some((l) => l.innerText.trim().length > 2)), 'the field has a label that can be read');
  const before = asked;
  ok(await find('BEACON') === '2,1' && await find(' 10.99.0.7 ') === '3', 'by the title in capitals, and by an address with a space around it');
  ok(await find('1200113') === '3', 'by the number of the rule');
  ok(await seen(cards.first(), 3000) && await find('kitchen') === '2' && await find('10.99.0.8') === '2', 'by the name of the device, and by its address all the same');
  ok(asked === before, 'searching asks the device nothing');
  await find('beacon'); await chip('High').click();
  ok(await shown() === '1' && /\b2\b/.test(await chip('High').textContent()) && /\b3\b/.test(await chip('All').textContent()), 'with the severity together, and its numbers stay those of all detections');
  await chip('All').click();
  ok(await find('nothing-like-this') === '' && await vis(page.locator('text=No detection matches.')) && !(await vis(page.locator('text=good news'))), 'nothing found: said, and not called good news');
  await find('beacon'); await field.focus();
  list = [det(4, 1200142, 'Regular beacon', 2, '10.99.0.10'), ...list];
  await page.evaluate((data) => window.__stream.dispatchEvent(new MessageEvent('update', { data })), JSON.stringify({ detections: list.slice(0, 5), incidents: [], qsecbit: [] }));
  let got = ''; for (let i = 0; i < 20 && got !== '4,2,1'; i++) { await page.waitForTimeout(250); got = await shown(); }
  ok(got === '4,2,1' && await field.inputValue() === 'beacon' && await field.evaluate((e) => document.activeElement === e), 'a new detection: found by the same word, and the focus stays in the field');
  await page.setViewportSize({ width: 390, height: 844 }); await page.waitForTimeout(200);
  ok(await vis(field) && await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone: the field is there, and nothing to scroll sideways');
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.unroute('**/api/**');
}
