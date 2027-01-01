// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Timeline: one field finds an event, and an export holds exactly what is shown.
//  - the text is looked for in the title and in the second line, without regard to capitals or to spaces around it;
//  - together with the kind and the period; the number on the button, the CSV and the JSON follow;
//  - nothing left is not the same as no event at all; "Clear" brings everything back;
//  - looking for something asks the device nothing.
import { readFileSync } from 'node:fs';

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000), old = now - 3 * 86400;
  let asked = 0, empty = false;
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (/^\/api\/(incidents|detections|devices)$/.test(p)) asked++;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/incidents') return r.fulfill(json(empty ? { count: 0, incidents: [] } : { count: 1, incidents: [{ id: 'inc:heqk:10.66.0.8', ts: now, title: 'Port scan', device_ip: '10.66.0.8', priority: 'HIGH', status: 'open', threat_score: 1 }] }));
    if (p === '/api/detections') return r.fulfill(json({ count: 0, detections: [] }));
    if (p === '/api/devices') return r.fulfill(json(empty ? { count: 0, devices: [] } : { count: 2, devices: [
      { id: 'd1', ip: '10.66.0.7', mac: '02:00:00:00:00:07', first_seen: now, last_seen: now, source: 'dhcp', policy: 'full', label: 'Living room TV' },
      { id: 'd2', ip: '10.66.0.9', mac: '02:00:00:00:00:09', first_seen: old, last_seen: now, source: 'dhcp', policy: 'full', label: 'Bedroom TV' }] }));
    return r.fulfill(json({}, 404));
  });
  await go('/observe/events', 500);
  const field = page.getByLabel('Find an event', { exact: true }), rows = page.locator('.tl-item'), clear = page.locator('button:text-is("Clear")');
  const button = page.locator('button:has-text("Export ")');
  ok(await seen(rows.nth(2), 8000) && await rows.count() === 3 && await field.count() === 1, 'three events, and one field with its label');
  const find = async (text) => { await field.fill(text); await page.waitForTimeout(150); return (await rows.locator('.l0-ev-sub').allTextContents()).map((x) => x.split(' · ')[0]).join(); };
  const before = asked;
  ok(await find('PORT SCAN') === '10.66.0.8', 'by the title, in capitals too');
  ok(await find(' tv ') === 'Living room TV,Bedroom TV', 'by the second line; spaces around the word do not count');
  ok(/Export 2 events/.test(await button.textContent()), 'the button has the number of the events shown');
  const saved = async () => { const [d] = await Promise.all([page.waitForEvent('download'), button.click()]); return readFileSync(await d.path(), 'utf8'); };
  const csv = (await saved()).trim().split('\n');
  ok(csv.length === 3 && csv.slice(1).every((l) => /TV/.test(l)), 'CSV: the header and exactly these two');
  await page.click('.l0-chip:text-is("JSON")');
  const js = JSON.parse(await saved());
  ok(js.source === 'device' && js.events.length === 2 && js.events.every((e) => /TV/.test(e.detail)), 'JSON: the same two');
  await page.click('.l0-chip:text-is("Today")'); await page.waitForTimeout(150);
  ok(await rows.count() === 1 && await vis(rows.filter({ hasText: 'Living room TV' })), 'together with the period');
  await page.click('.l0-chip:text-is("Everything kept")'); await page.click('.l0-chip:text-is("Security")'); await page.waitForTimeout(150);
  ok(await rows.count() === 0 && await vis(page.locator('text=No event matches.')) && !(await vis(page.locator('text=Nothing to show yet'))) && await button.isDisabled(), 'together with the kind: nothing left is said, and there is nothing to export');
  await page.click('.l0-chip:text-is("All")'); await clear.click(); await page.waitForTimeout(150);
  ok(await field.inputValue() === '' && await rows.count() === 3 && await clear.isDisabled(), '"Clear" brings every event back');
  ok(before >= 3 && asked === before, 'looking for something asks the device nothing');
  await page.setViewportSize({ width: 390, height: 844 }); await page.waitForTimeout(200);
  ok(await vis(field) && await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone: the field is there, and nothing to scroll sideways');
  await page.setViewportSize({ width: 1440, height: 900 });
  empty = true; await go('/observe/events', 1500);
  ok(await vis(page.locator('text=Nothing to show yet')) && !(await vis(page.locator('text=No event matches.'))), 'a device without events keeps its own sentence');
  await page.unroute('**/api/**');
}
