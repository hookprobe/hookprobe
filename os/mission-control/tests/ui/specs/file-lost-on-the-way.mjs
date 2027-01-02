// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// One file of a page gets lost on the way, or the device is busy for a moment: the page asks for it again and comes alive
// without a reload (scripts/shared-inline-scripts.mjs). It asks again eight times at the most.
import { readFileSync } from 'node:fs';

export default async function (t) {
  const { page, ok, base } = t;
  // The pages run under the rules that the device sends with them, or a handler in a tag could work here and not there.
  const rules = readFileSync(new URL('../../../../kernel/kernel/src/http.rs', import.meta.url), 'utf8').match(/CSP_HTML: &str = "Content-Security-Policy: ([^"\\]+)/)[1];
  let lost = '', times = 0, how = 'lost', asked = [];
  await page.route('**/*', async (r) => {
    const q = r.request(), p = new URL(q.url()).pathname;
    if (p.startsWith('/api/')) return r.fulfill({ status: p === '/api/health' ? 200 : 503, contentType: 'application/json', body: '{"substrate":"heqk","mode":"standalone"}' });
    if (p === lost) { asked.push(q.url()); if (asked.length <= times) return how === 'lost' ? r.abort('connectionreset') : r.fulfill({ status: 503, contentType: 'text/plain', body: 'busy' }); }
    if (q.resourceType() === 'document') { const a = await r.fetch(); return r.fulfill({ response: a, headers: { ...a.headers(), 'content-security-policy': rules } }); }
    return r.continue();
  });
  const alive = () => page.waitForFunction(() => !!document.querySelector('main') && !document.querySelector('astro-island[ssr]')
    && getComputedStyle(document.documentElement).getPropertyValue('--hp-surface') !== '' && !!document.documentElement.dataset.theme, null, { timeout: 5000 }).then(() => true, () => false);

  for (const url of ['/', '/network/devices/']) {
    await page.goto(base + url); ok(await alive(), `${url}: with every file there, the page comes alive under the device's rules`);
    // Read from the page itself, so that a file that is shared later is tried as well.
    const files = await page.$$eval('script[src], link[rel=stylesheet]', (l) => l.map((e) => new URL(e.src || e.href).pathname));
    ok(files.length >= 3, `${url}: ${files.length} files hold the page up`);
    for (const f of files) for (const [h, n] of [['lost', 1], ['busy', 2]]) {
      lost = f; how = h; times = n; asked = [];
      await page.goto(base + url);
      const well = await alive();
      for (let i = 0; i < 40 && asked.length <= n; i++) await page.waitForTimeout(100);   // without the theme script the page lives before it has asked again
      ok(well && asked.length === n + 1, `${url}: ${f.split('/').pop()} ${h === 'lost' ? 'lost once' : 'refused twice'}, and the page comes alive by itself`);
    }
  }
  ok(asked.every((u, i) => asked.indexOf(u) === i), 'each time under an address of its own, so that no kept failure answers');

  how = 'busy'; times = 99; asked = []; lost = await page.locator('script[src]').last().evaluate((e) => new URL(e.src).pathname);
  await page.clock.install(); await page.goto(base + '/');
  for (let i = 0; i < 12; i++) { await page.clock.runFor(5000); await page.waitForTimeout(40); }
  ok(asked.length === 9, `a file that never comes is asked for nine times in all, and not for ever (${asked.length})`);
}
