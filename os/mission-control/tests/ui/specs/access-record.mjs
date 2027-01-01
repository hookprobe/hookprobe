// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Identity and access: what was done and refused since the last start (GET /api/access, kernel/src/access.rs).
//  - one line for each row, newest first: what, from where, when, how often; all seven kinds have words, an unknown one is not left out;
//  - a time from before the clock was set is no date in 1970; text of the device is never markup;
//  - ten rows, then the rest; read when the page opens and with the button, never by itself;
//  - a device without the route, and sample data: no card.
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const KERNEL = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..', 'kernel');

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const T = 1798790000, KEPT = 'Kept in memory. It begins again after each restart.';
  const row = (what, n, o = {}) => ({ what, user: null, session: null, src_ip: `10.99.0.${n}`, src_mac: null, op: '/api/login', why: '', first: T - n, last: T - n, count: 1, ...o });
  const seven = ['signed_in', 'signed_out', 'session_moved', 'key_refused', 'slowed_down', 'denied', 'changed'];
  const names = readFileSync(join(KERNEL, 'hal/src/access.rs'), 'utf8').match(/WHAT_NAMES[^=]*= \[([^\]]*)\]/)?.[1].match(/\w+/g).join();
  ok(names === seven.join(), `kernel: these seven kinds (${names})`);
  let rows = [], status = 200, asked = [];
  const card = page.locator('.pcard').filter({ hasText: KEPT }), open = async () => { await page.goto('about:blank'); asked = []; await go('/admin/identity/#identity', 1200); };
  const text = async () => (await card.innerText()).replace(/\s+/g, ' ');

  await open();
  ok(await seen(page.locator('text=Change device password').first(), 5000) && await card.count() === 0, 'sample data: no card');
  await page.route('**/api/**', (r) => {
    const u = new URL(r.request().url());
    if (u.pathname === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (u.pathname === '/api/access') { asked.push(u.search); return r.fulfill(status === 200 ? json({ totals: {}, findings: 0, kept: 'memory', sessions: [], rows }) : json({ error: 'not found' }, status)); }
    return r.fulfill(json({}, 404));
  });
  status = 404; await open();
  ok(await seen(page.locator('text=Change device password').first(), 5000) && await card.count() === 0, 'a device that does not know this request: no card');

  status = 200; await open();
  ok(await seen(card, 5000) && /Nothing yet since the last start\./.test(await text()), 'no row: said');

  rows = seven.map((w, i) => row(w, 11 + i));
  rows[3] = row('key_refused', 14, { first: T - 3600, last: T - 14, count: 3 });
  rows[5] = row('denied', 16, { op: '/api/actions', why: 'no <b>token</b>' });
  rows[6] = row('changed', 17, { user: 'owner', session: '1a2b3c4d', op: '/api/owner-rules', first: 90, last: 95 });
  rows.push(row('something_new', 18, { op: '/api/brand-new' }));
  await open();
  await seen(card.getByText('10.99.0.18'), 5000);
  const all = await text(), at = [11, 12, 13, 14, 15, 16, 17, 18].map((n) => all.indexOf(`10.99.0.${n}`));
  ok(at.every((p, i) => p >= 0 && (i === 0 || p > at[i - 1])), 'every row, with its address, in the order of the device');
  ok(!/signed_in|signed_out|session_moved|key_refused|slowed_down|\bdenied\b|something_new/.test(all) && /Another event/.test(all), 'all seven kinds in words, and an unknown one as "Another event"');
  ok(/Accepted: one of your rules/.test(all) && !/Changed: /.test(all) && /A plan that you only looked at is listed as accepted too\./.test(all), 'a request that was let through is "accepted": the device counts a plan the same way, so the page does not say that something changed');
  ok(/\b3 times\b|×\s?3|3×/.test(all), 'a wrong key tried three times says so');
  ok(!/\/api\/(login|actions|owner-rules)\b/.test(all) && all.includes('/api/brand-new'), 'known requests in words, an unknown one as the device sent it');
  ok(all.includes('no <b>token</b>') && await card.locator('b', { hasText: 'token' }).count() === 0, 'the reason is plain text, never markup');
  ok(/before the clock was set/.test(all) && !/1970/.test(all), 'a time from before the clock was set: said, and no date in 1970');
  ok(asked.length === 1 && /limit=128/.test(asked[0]), 'asked once, for all rows that the device keeps');

  rows = Array.from({ length: 14 }, (_, i) => row('changed', 31 + i));
  await card.locator('button', { hasText: 'Read again' }).click();
  ok(await seen(card.getByText('10.99.0.40'), 5000) && !/10\.99\.0\.41/.test(await text()) && asked.length === 2, 'read again with the button: ten rows');
  await card.locator('button').filter({ hasText: /14|\b4\b|all|more/i }).first().click(); await page.waitForTimeout(200);
  ok(/10\.99\.0\.44/.test(await text()), 'and the rest with a button');
  await page.setViewportSize({ width: 390, height: 844 }); await page.waitForTimeout(200);
  ok(await vis(card) && await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone: nothing to scroll sideways');
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.unroute('**/api/**');
}
