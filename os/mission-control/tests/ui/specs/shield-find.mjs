// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Shield, "Recent lookups": one field and one switch find a lookup.
//  - the text is looked for in the name that was asked for, the device's name and its address, without regard to capitals;
//  - "Blocked only" keeps what the page marks as blocked; both work together;
//  - nothing left is not the same as an empty log; the number of lookups that the device sent is said;
//  - a new answer of the device keeps the text, the switch and the focus.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000);
  let dns = 0, empty = false;
  const at = (k, client, name, verdict) => ({ ts: now - 60 - k, client, qtype: 1, name, verdict });
  const first = [at(1, '10.66.0.7', 'video.example', 'allowed'), at(2, '10.66.0.7', 'ads.example', 'blocked'), at(3, '10.66.0.8', 'news.test', 'allowed'), at(4, '10.66.0.8', 'track.test', 'blocked-cname')];
  let recent = first;
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/devices') return r.fulfill(json({ count: 1, devices: [{ id: 'd1', ip: '10.66.0.7', mac: '02:00:00:00:00:07', first_seen: now - 600, last_seen: now, source: 'dhcp', policy: 'full', label: 'Living room TV' }] }));
    if (p === '/api/dns') { dns++; const list = empty ? [] : recent; return r.fulfill(json({
      lists: { blocked_domains: 10, allowed_domains: 0, block_file: 'loaded', allow_file: 'none', signed: true, generation: 1, skipped_lines: 0, truncated: 0, refused: null },
      policy: { encrypted_dns: 'block', private_relay: 'report' }, counters: { allowed: 2, blocked: 2 }, top_blocked: [], clients: [], recent: list, recent_count: list.length })); }
    if (p === '/api/actions') return r.fulfill(json({ active: [], audit: [] }));
    return r.fulfill(json({}, 404));
  });
  await go('/network/dns', 500);
  const panel = page.locator('section[aria-label="Recent lookups"]');
  const field = panel.locator('input'), only = panel.locator('button[aria-pressed]:has-text("Blocked only")');
  const names = async () => (await panel.locator('ul[aria-label^="Recent DNS queries"] .shield-domain').allTextContents()).map((x) => x.trim()).join();
  ok(await seen(field, 8000) && await field.count() === 1 && await only.count() === 1 && await only.getAttribute('aria-pressed') === 'false', 'one field and one switch, the switch is off');
  ok(await field.evaluate((e) => [...(e.labels ?? [])].some((l) => l.innerText.trim().length > 2)), 'the field has a label that can be read');
  ok(await names() === 'video.example,ads.example,news.test,track.test', 'at first every lookup is shown');
  const find = async (text) => { await field.fill(text); await page.waitForTimeout(150); return names(); };
  ok(await find('NEWS') === 'news.test', 'by the name that was asked for, in capitals too');
  ok(await find('living room') === 'video.example,ads.example', 'by the name of the device');
  ok(await find('66.0.8') === 'news.test,track.test', 'by its address');
  await only.click(); await page.waitForTimeout(150);
  ok(await only.getAttribute('aria-pressed') === 'true' && await names() === 'track.test', '"Blocked only" works together with the text');
  ok(await find('') === 'ads.example,track.test', '"Blocked only" alone: both kinds of a block');
  ok(await find('nothing-like-this') === '' && await vis(panel.locator('text=No lookup matches.')) && !(await vis(panel.locator('text=The query log is empty.'))), 'nothing left: said, and not as an empty log');
  ok(/\b4\b/.test(await panel.innerText()), 'how many lookups the device sent is said');
  await find('example'); await field.focus();
  recent = [at(0, '10.66.0.7', 'late.example', 'blocked'), ...first];
  const had = dns; for (let i = 0; i < 24 && dns === had; i++) await page.waitForTimeout(500);
  await page.waitForTimeout(400);
  ok(dns > had && await names() === 'late.example,ads.example' && await field.inputValue() === 'example' && await only.getAttribute('aria-pressed') === 'true', 'a new answer: the text and the switch stay, and the new lookup is found');
  ok(await field.evaluate((e) => document.activeElement === e), 'and the focus stays in the field');
  await page.setViewportSize({ width: 390, height: 844 }); await page.waitForTimeout(200);
  ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone: nothing to scroll sideways');
  await page.setViewportSize({ width: 1440, height: 900 });
  empty = true; await go('/network/dns', 1500);
  ok(await vis(panel.locator('text=The query log is empty.')) && !(await vis(panel.locator('text=No lookup matches.'))), 'an empty log keeps its own sentence');
  await page.unroute('**/api/**');
}
