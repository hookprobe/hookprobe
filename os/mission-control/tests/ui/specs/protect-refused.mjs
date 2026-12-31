// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Protect, Enforcement & isolation: what the device refused before any rule of the owner (`/api/health` `inspection`).
//  - the keys are the ones that the kernel writes; the two counts of broken-up packets are added;
//  - a count that is missing reads "not reported", never zero; a sum needs both of its counts;
//  - a device without `inspection` says that it is not reported; no row calls a count an attack.
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..', '..');

export default async function (t) {
  const { page, ok, go } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const card = page.locator('section[aria-label="Refused before any rule of yours"]');
  const full = { ids_drop_out: 1200, ids_drop_in: 31, bind_drop: 0, chaddr_spoof: 4, gw_claims: 5, frag_drop: 6, out_frag_drop: 7 };
  const names = readFileSync(join(ROOT, 'os/kernel/kernel/src/inspstats.rs'), 'utf8');
  ok(Object.keys(full).every((k) => names.includes(`"${k}"`)), 'the kernel writes every key that the card reads');

  const open = async (inspection) => {
    await page.unroute('**/api/**').catch(() => {});
    await page.route('**/api/**', (r) => new URL(r.request().url()).pathname === '/api/health'
      ? r.fulfill(json({ substrate: 'heqk', mode: 'standalone', ...(inspection ? { inspection } : {}) })) : r.fulfill(json({}, 404)));
    await go('/protect/firewall', 1200);
    await page.click('.tab:has-text("Enforcement")'); await page.waitForTimeout(300);
    return (await card.locator('.prow').allTextContents()).map((x) => x.replace(/[,.\s\u00a0\u202f]/g, ''));
  };
  const ends = (rows, want) => rows.length === 6 && want.every((w, i) => rows[i].endsWith(w));

  ok(ends(await open(full), ['1200', '31', '0', '4', '5', '13']), 'six counts, the broken-up packets of both directions added');
  const text = await card.textContent();
  ok(/IPv4/.test(text) && /only while the device is the access point/.test(text) && /address on hold/.test(text) && /learned nothing/.test(text) && !/attack/i.test(text), 'the limits are said, and nothing is called an attack');
  const { frag_drop: _f, chaddr_spoof: _c, ...part } = full;
  ok(ends(await open(part), ['1200', '31', '0', 'notreported', '5', 'notreported']), 'a missing count, and a sum with one of its counts missing: not reported, never zero');
  ok((await open(null)).length === 0 && /not reported/.test(await card.textContent()), 'a device without the counters: said, and no rows');
  await page.setViewportSize({ width: 390, height: 844 }); await open(full);
  ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone: nothing to scroll sideways');
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.unroute('**/api/**');
}
