// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Shield names the devices (`/api/dns` has addresses only; the names come from `/api/devices`):
//  - the name and the address, in the list of devices, in the sentence about going around Shield and in the lookups;
//  - a lookup from before the lease of the device that has the address now keeps the address alone;
//  - a device without a name keeps its address; an action still goes to the address;
//  - messages that Shield could not read are said, and only when there are some: they are in no other number;
//  - the device list is asked for once, not with every new answer of Shield.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000), acts = [];
  let asked = 0, dns = 0, unread = 0;
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/devices') { asked++; return r.fulfill(json({ count: 2, devices: [
      { id: 'd1', ip: '10.66.0.7', mac: '02:00:00:00:00:07', first_seen: now - 600, last_seen: now, source: 'dhcp', policy: 'full', label: 'Living room TV' },
      { id: 'd2', ip: '10.66.0.8', mac: '02:00:00:00:00:08', first_seen: now - 600, last_seen: now, source: 'dhcp', policy: 'full', label: null }] })); }
    if (p === '/api/dns') { dns++; return r.fulfill(json({
      lists: { blocked_domains: 10, allowed_domains: 0, block_file: 'loaded', allow_file: 'none', signed: true, generation: 1, skipped_lines: 0, truncated: 0, refused: null },
      policy: { encrypted_dns: 'block', private_relay: 'report' }, counters: { allowed: 3, blocked: 1, unparsable: unread }, top_blocked: [],
      clients: [{ ip: '10.66.0.7', queries: 9, blocked: 1, bypass: 1, last_bypass: 'doh-blocked' }, { ip: '10.66.0.8', queries: 4, blocked: 0, bypass: 0 }],
      recent: [{ ts: now - 60, client: '10.66.0.7', qtype: 1, name: 'new.example', verdict: 'allowed' }, { ts: now - 5000, client: '10.66.0.7', qtype: 1, name: 'old.example', verdict: 'allowed' }], recent_count: 2 })); }
    if (p === '/api/actions' && m === 'POST') { acts.push(Object.fromEntries(new URLSearchParams(r.request().postData() ?? ''))); return r.fulfill(json({ ok: true, id: 1 })); }
    if (p === '/api/actions') return r.fulfill(json({ active: [], audit: [] }));
    return r.fulfill(json({}, 404));
  });
  await go('/network/dns', 500);
  const passed = page.locator('.shield-statline', { hasText: 'Shield could not read' });
  const row = (text) => page.locator('.shield-list-row', { hasText: text });
  ok(await seen(row('9 queries').locator('text=Living room TV · 10.66.0.7'), 8000), 'Devices: the name, and the address after it');
  ok((await row('4 queries').locator('.shield-domain').textContent()).trim() === '10.66.0.8', 'Devices: a device without a name keeps its address alone');
  ok(await vis(page.locator('.plan-diff-warn', { hasText: 'Living room TV · 10.66.0.7 (' })), 'going around Shield: the sentence names the device');
  ok(/Living room TV · 10\.66\.0\.7/.test(await row('new.example').textContent()), 'Recent lookups: the device that had the address then');
  const old = await row('old.example').textContent();
  ok(/10\.66\.0\.7/.test(old) && !/Living room/.test(old), 'Recent lookups: older than the lease of today: only the address');
  await row('9 queries').locator('button:has-text("Hold 1 h")').click();
  const sheet = page.locator('#approve-body');
  ok(await seen(sheet, 3000) && /10\.66\.0\.7/.test(await sheet.textContent()), 'Hold: the question shows the address');
  await t.approve({ reason: 'test' }); await page.waitForTimeout(500);
  ok(acts.length === 1 && acts[0].target === '10.66.0.7', 'Hold: goes to the address');
  ok(await passed.count() === 0, 'every lookup was read: nothing is said about it');
  const before = asked; await page.waitForTimeout(4500);
  ok(dns >= 3 && asked === before, 'new answers of Shield do not ask for the device list again');
  unread = 1; await go('/network/dns', 1500);
  ok(/could not read 1 more message that devices sent as lookups, and let it pass unfiltered/.test((await passed.allTextContents()).join()), 'one message that could not be read: said');
  unread = 1200; await go('/network/dns', 1500);
  ok(/could not read 1.?200 more messages that devices sent as lookups, and let them pass unfiltered/.test((await passed.allTextContents()).join()), 'many: said with the number');
  ok(await vis(page.locator('.shield-statline', { hasText: '1 blocked of 4 lookups' })), 'and they are not counted among the lookups that were read');
  await page.unroute('**/api/**');
}
