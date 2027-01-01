// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Protect: your own rules as a file, for your records. A reset removes them, and the device cannot load the file.
//  - every rule, also one without effect, with the reason; names of domains that a spreadsheet would run stay text;
//  - no button with sample data or without a rule; saving asks the device nothing.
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
  const save = page.locator('main button').filter({ hasText: /\bCSV\b/ });
  await go('/protect/firewall', 1000);
  ok(await seen(page.locator('.obs-table tbody tr'), 5000) && await save.count() === 0, 'sample data: no button');
  const PINNED = 'signed DEVICES.TXT line (pinned)';
  const rule = (seq, kind, target, value, o = {}) => ({ seq, kind, target, value, effective: true, shadowed_by: null, ...o });
  let rules = [], asked = 0;
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/owner-rules') { asked++; return r.fulfill(json({ persistent: true, journal: { records: rules.length, damaged: false, full: false }, rules, refused: [] })); }
    return r.fulfill(json({}, 404));
  });
  await go('/protect/firewall', 1000);
  ok(await seen(page.locator('text=No owner rules.'), 5000) && await save.count() === 0, 'a device without a rule: no button');

  rules = [rule(1, 'device_label', '02:00:00:00:00:0a', 'Frigider Ștefan, "nou"'), rule(2, 'shield_block', 'ads.example', 'block'),
    rule(3, 'device_policy', '02:00:00:00:00:0b', 'internet_only', { effective: false, shadowed_by: PINNED }), rule(4, 'future_kind', '=1+1', 'x')];
  await go('/protect/firewall', 1000);
  ok(await seen(save, 5000) && /\b4\b/.test(await save.textContent()), 'one button, and it says four');
  ok(await vis(page.locator('main').getByText('For your records. The device cannot load this file.')), 'said beside it: for your records only');
  let quiet = false, raw = '', rows = [], name = '';
  for (let i = 0; i < 3 && !quiet; i++) {   // the page reads its rules again by itself, so one save may fall on that
    const before = asked;
    const [d] = await Promise.all([page.waitForEvent('download'), save.click()]);
    quiet = asked === before; raw = readFileSync(await d.path(), 'utf8'); rows = parse(raw.replace(/^\ufeff/, '')); name = d.suggestedFilename();
  }
  ok(/\.csv$/.test(name) && raw.startsWith('\ufeff') && quiet, 'a CSV marked as UTF-8, and the device is not asked for it');
  const [head, label, block, zone, odd] = rows;
  ok(rows.length === 5 && rows.every((r) => r.length === 5) && [/kind/i, /target/i, /value/i, /effect/i, /instead/i].every((w, i) => w.test(head[i])), `five columns in their order (${head?.join(' | ')})`);
  ok(label[0] === 'Name' && label[1] === '02:00:00:00:00:0a' && label[2] === 'Frigider Ștefan, "nou"' && label[4] === '', 'a name, with a comma, quotes and an accent');
  ok(block[0] === 'Always block' && block[1] === 'ads.example' && block[3] !== zone[3] && block[4] === '', 'a rule in effect: nothing decides instead');
  ok(zone[0] === 'Device zone' && /DEVICES\.TXT/.test(zone[4]), 'a rule without effect is there too, with the reason');
  ok(odd[0] === 'future_kind' && odd[1] === "'=1+1", 'an unknown kind as the device sent it, and a formula is plain text');
  await page.setViewportSize({ width: 390, height: 844 }); await page.waitForTimeout(200);
  ok(await vis(save) && await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone: the button is there, and nothing to scroll sideways');
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.unroute('**/api/**');
}
