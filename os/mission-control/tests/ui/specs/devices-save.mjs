// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// My Network, the list: save the devices shown as a file.
//  - ten columns in a fixed order, times in UTC; the rows shown, in their order, and the button says how many;
//  - what a name rests on is said, and a name that a device chose itself is not presented as checked;
//  - what the device does not know is an empty cell, also a time from before its clock was set;
//  - a name that a spreadsheet would run as a formula is plain text;
//  - with sample data there is nothing to save; saving asks the device nothing.
import { readFileSync } from 'node:fs';

/** The cells of a CSV, with quotes. */
function parse(text) {
  const rows = [[]]; let cell = '', quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) { if (c !== '"') cell += c; else if (text[i + 1] === '"') { cell += '"'; i++; } else quoted = false; }
    else if (c === '"') quoted = true;
    else if (c === ',') { rows.at(-1).push(cell); cell = ''; }
    else if (c === '\n') { rows.at(-1).push(cell.replace(/\r$/, '')); cell = ''; rows.push([]); }
    else cell += c;
  }
  if (cell || rows.at(-1).length) rows.at(-1).push(cell); else rows.pop();
  return rows;
}

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const save = page.locator('main button').filter({ hasText: /\b(save|export|download)\b/i });
  await go('/network/devices', 1200);
  ok(await seen(page.locator('table.l0-table tbody tr'), 5000) && await save.count() === 0, 'sample data: no button');

  const T1 = 1798700000, T2 = 1798790000;
  let asked = 0, raw = '';
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/devices') { asked++; return r.fulfill(json({ count: 3, devices: [
      { id: 'd1', ip: '10.66.0.10', mac: '02:00:00:00:00:0a', first_seen: T1, last_seen: T2, source: 'dhcp', policy: 'internet_only', active: true, label: 'Lamp, "left"', vendor: 'Lumen Works', category: 'light' },
      { id: 'd2', ip: '10.66.0.9', mac: '02:00:00:00:00:09', first_seen: 95, last_seen: 120, source: 'dhcp', policy: 'full', active: false, label: null, hostname: '=1+1' },
      { id: 'd3', ip: '10.66.0.100', mac: null, first_seen: T1, last_seen: T2 }] })); }
    return r.fulfill(json({}, 404));
  });
  await go('/network/devices', 800);
  ok(await seen(page.locator('tbody tr', { hasText: '10.66.0.100' }), 8000) && await save.count() === 1 && /\b3\b/.test(await save.textContent()), 'one button, and it says three');
  ok(await vis(page.locator('main p, main div').filter({ hasText: /stays on this computer/ })) && await vis(page.locator('main').getByText(/hardware address/i)), 'said beside it: the file stays on this computer and holds hardware addresses');
  const quiet = [];   // the page asks for its devices again by itself, so one of the two saves may fall on that
  const file = async () => { const before = asked; const [d] = await Promise.all([page.waitForEvent('download'), save.click()]); quiet.push(asked === before); return { name: d.suggestedFilename(), rows: parse((raw = readFileSync(await d.path(), 'utf8')).replace(/^\ufeff/, '')) }; };
  const a = await file(), [head, lamp, odd, bare] = a.rows;
  ok(/\.csv$/.test(a.name) && a.rows.length === 4 && a.rows.every((r) => r.length === 10), 'a CSV with a header, three rows and ten columns');
  ok(raw.startsWith('\ufeff'), 'marked as UTF-8: Excel shows ș and ü in a name as they are');
  const want = [/^name$/i, /name/i, /^(ip.?)?address$/i, /hardware|mac/i, /maker|vendor/i, /kind/i, /zone/i, /first/i, /last/i, /status/i];
  ok(want.every((w, i) => w.test(head[i].replace(/_/g, ' '))), `the columns in their order (${head.join(' | ')})`);
  ok(lamp[0] === 'Lamp, "left"' && /^Given by the owner/.test(lamp[1]) && lamp[2] === '10.66.0.10' && lamp[3] === '02:00:00:00:00:0a' && lamp[4] === 'Lumen Works' && lamp[5] === 'light' && lamp[6] === 'Internet only', 'a known device: every cell, and a name with a comma and quotes');
  const iso = (s) => new Date(s * 1000).toISOString();
  ok([lamp[7], lamp[8]].every((v, i) => /Z$/.test(v) && Date.parse(v) === Date.parse(iso([T1, T2][i]))) && lamp[9] === 'Online', 'times in UTC, and the status as on the page');
  ok(odd[0] === "'=1+1" && /^Sent by the device/.test(odd[1]) && /Not checked/.test(odd[1]), 'a name that is a formula is plain text, and is said to be not checked');
  ok(odd[7] === '' && odd[8] === '' && odd[9] === 'Lease expired', 'times from before the clock was set: empty, and no date in 1970');
  ok(bare[2] === '10.66.0.100' && [0, 1, 3, 4, 5].every((i) => bare[i] === ''), 'what the device does not know: empty cells');
  await page.locator('#device-find').fill('10.66.0.1'); await page.locator('thead button:has-text("Address")').click(); await page.waitForTimeout(200);
  ok(/\b2\b/.test(await save.textContent()) && (await file()).rows.slice(1).map((r) => r[2]).join() === '10.66.0.10,10.66.0.100', 'after finding and sorting: the rows shown, in their order');
  await page.locator('#device-find').fill('nothing-like-this'); await page.waitForTimeout(200);
  ok(await save.count() === 0 || await save.isDisabled(), 'nothing shown: nothing to save');
  ok(quiet.some(Boolean), 'saving asks the device nothing');
  await page.setViewportSize({ width: 390, height: 844 }); await page.locator('#device-find').fill(''); await page.waitForTimeout(200);
  ok(await vis(save) && await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone: the button is there, and the page does not scroll sideways');
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.unroute('**/api/**');
}
