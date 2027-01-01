// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Identity and access: save the record of what was done and refused as a file (GET /api/access is gone after a restart).
//  - ten columns, times in UTC; all rows read are in it, also those the card does not show yet;
//  - what the device does not know, and a time from before the clock was set, is an empty cell; a formula is plain text;
//  - no button without a row; saving asks the device nothing.
import { readFileSync } from 'node:fs';

/** The cells of a CSV, with quotes. */
function parse(text) {
  const rows = [[]]; let cell = '', quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) { if (c !== '"') cell += c; else if (text[i + 1] === '"') { cell += '"'; i++; } else quoted = false; }
    else if (c === '"') quoted = true;
    else if (c === ',') { rows.at(-1).push(cell); cell = ''; }
    else if (c === '\n') { rows.at(-1).push(cell); cell = ''; rows.push([]); }
    else cell += c;
  }
  if (cell || rows.at(-1).length) rows.at(-1).push(cell); else rows.pop();
  return rows;
}

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const T = 1798790000, iso = (s) => new Date(s * 1000).toISOString();
  const row = (n, o = {}) => ({ what: 'changed', user: 'owner', session: '1a2b3c4d', src_ip: `10.99.0.${n}`, src_mac: '02:00:00:00:00:0a', op: '/api/actions', why: '', first: T - n, last: T - n, count: 1, ...o });
  let rows = [], asked = 0;
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/access') { asked++; return r.fulfill(json({ totals: {}, findings: 0, kept: 'memory', sessions: [], rows })); }
    return r.fulfill(json({}, 404));
  });
  const card = page.locator('[data-access-record]'), save = card.locator('button').filter({ hasText: /\bCSV\b/ });
  const open = async () => { await page.goto('about:blank'); await go('/admin/identity/#identity', 1200); };
  await open();
  ok(await seen(card, 5000) && await save.count() === 0, 'no row: no button');

  rows = [row(11, { first: T - 3600, count: 3 }), row(12, { what: 'key_refused', user: null, session: null, src_ip: null, src_mac: null, op: '/api/login', first: 90, last: 95 }), row(13, { what: 'denied', why: '=1+1, "x"' }), ...Array.from({ length: 11 }, (_, i) => row(21 + i))];
  await open();
  ok(await seen(save, 5000) && /\b14\b/.test(await save.textContent()), 'the button says fourteen, and ten are shown');
  const said = (await card.innerText()).replace(/\s+/g, ' ');
  ok(/stays on this computer/.test(said) && /since the last start/.test(said), 'said beside it: where the file stays, and since when it counts');
  const before = asked;
  const [d] = await Promise.all([page.waitForEvent('download'), save.click()]);
  const raw = readFileSync(await d.path(), 'utf8'), [head, first, wrong, refused, ...rest] = parse(raw.replace(/^\ufeff/, ''));
  ok(/\.csv$/.test(d.suggestedFilename()) && raw.startsWith('\ufeff') && asked === before, 'a CSV marked as UTF-8, and the device is not asked for it');
  const want = [/what/i, /request/i, /reason/i, /signed in as|user/i, /session/i, /address/i, /hardware|mac/i, /first/i, /last/i, /count|times/i];
  ok(head.length === 10 && want.every((w, i) => w.test(head[i])), `ten columns in their order (${head.join(' | ')})`);
  ok(rest.length === 11 && rest.at(-1)[5] === '10.99.0.31', 'every row is in it, also the ones the card does not show');
  ok(first[3] === 'owner' && first[4] === '1a2b3c4d' && first[5] === '10.99.0.11' && first[6] === '02:00:00:00:00:0a' && first[7] === iso(T - 3600) && first[8] === iso(T - 11) && first[9] === '3', 'a known row: every cell, with both times in UTC');
  ok([3, 4, 5, 6, 7, 8].every((i) => wrong[i] === '') && wrong[0] !== '', 'what the device does not know, and a time from before the clock was set: empty cells');
  ok(refused[2] === "'=1+1, \"x\"", 'a reason that is a formula is plain text');
  await page.setViewportSize({ width: 390, height: 844 }); await page.waitForTimeout(200);
  ok(await vis(save) && await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone: the button is there, and nothing to scroll sideways');
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.unroute('**/api/**');
}
