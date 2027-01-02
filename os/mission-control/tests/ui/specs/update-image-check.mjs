// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// An update image is looked at before a byte of it is sent (store/osImage.ts): the device keeps its boot loader, and it finds
// out that an image brings another one only when the whole file has arrived. The right image still goes its way.
import { createHash } from 'node:crypto';

const LOADER = 2 << 20;
/** As `heqk8.img` is laid out: the boot loader and its padding, then the header of the system. */
const image = (loader) => { const f = Buffer.alloc(LOADER + 20_000); f.fill(loader, 0, 700_000); f.write('HQKPLD3\0', LOADER, 'latin1'); return f; };
const ours = createHash('sha256').update(image(7).subarray(0, LOADER)).digest('hex');

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  let loader = ours, posts = [];
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (r.request().method() === 'POST') posts.push(p);
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'c', next_seq: 4 }));
    if (p === '/api/system') return loader === 404 ? r.fulfill(json({}, 404)) : r.fulfill(json({ version: '0.0-26', codename: 'Zamolxis', build: 'm20', slot: loader ? 'A' : null, trial: false, svn: 2, boot_loader: loader, storage: null }));
    if (p === '/api/upload') return r.fulfill(json({ store: true, chunk_max: 16384, recent: [], in_flight: null, types: [{ type: 'os_image', cap: 5242880, generation: 2, source: 'boot', applies: 'next_boot' }] }));
    if (p === '/api/upload/begin') return r.fulfill(json({ ok: false, refused: 'made up for this test' }));
    return r.fulfill(json({}, 404));
  });
  const choose = async (buffer) => {
    posts = [];
    await go('/admin/identity', 1000);
    await page.locator('[aria-label="Operating system"] button:has-text("Update")').click(); await page.waitForTimeout(200);
    await page.setInputFiles('input[type=file]', { name: 'heqk8.img', mimeType: 'application/octet-stream', buffer });
    await page.click('button:has-text("Upload and verify")'); await page.waitForTimeout(500);
  };
  const asked = async () => await vis(page.locator('text=Update this device now?'));
  /** Every line of it can be read: on the screen, and not under the bar at its bottom or top. */
  const inView = async (l) => await l.evaluate((e) => { const b = e.getBoundingClientRect(); return [b.top + 2, b.bottom - 2].every((y) => e.contains(document.elementFromPoint(b.left + 4, y))); });
  const said = page.locator('[role="status"]', { hasText: 'Nothing was sent.' });

  await choose(image(8));
  ok(await seen(said.locator('text=This update has a different boot loader')) && !(await asked()) && !posts.length, 'another boot loader: said before the password is asked, and nothing is sent');
  ok(await page.locator('button:has-text("Upload and verify")').isEnabled(), 'another file can be chosen at once');
  for (const height of [800, 700, 560]) {
    await page.setViewportSize({ width: 390, height });
    await choose(image(8));
    ok(await seen(said) && await inView(said), `on a phone of ${height} pixels: the reason is on the screen, without scrolling`);
  }
  ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone: nothing to scroll sideways');
  await page.setViewportSize({ width: 1280, height: 900 });

  await choose(Buffer.alloc(6 << 20));
  ok(await seen(said.locator('text=This is not an update')) && !(await asked()) && !posts.length, 'the large image for the storage: named, and nothing is sent');

  await choose(image(7));
  ok(await asked(), 'the boot loader of the device: the question comes as before');
  await t.approve({ key: 'the old label password' }); await page.waitForTimeout(500);
  ok(posts.includes('/api/upload/begin') && await seen(page.locator('text=made up for this test')), 'and the upload begins');

  // No hash from the device (an older image, or no factory layout): it compares by itself, as before.
  for (const none of [null, 404]) { loader = none; await choose(image(8)); ok(await asked(), `${none === 404 ? 'no /api/system' : 'no hash'}: the device decides, as before`); }
}
