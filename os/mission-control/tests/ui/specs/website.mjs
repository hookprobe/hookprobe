// Administration → Website: only on a device that answers /api/site; the file says its generation; a lost answer goes on where the
// device is; what is said at the end is the device's own word.
const SIZE = 9000;
const file = (generation) => {
  const b = Buffer.alloc(SIZE, 7);
  b.write('HQPAGES1', 0, 'latin1'); b.write('HQSITE1\0', 8192, 'latin1');
  b.writeBigUInt64LE(BigInt(generation), 8200); b.writeBigUInt64LE(BigInt(SIZE - 8192), 8208);
  return { name: 'website.hqsite', mimeType: 'application/octet-stream', buffer: b };
};
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const ID = '00000000000000ab';
  let site = null, got = [], begun = null, drop = 0, end = null, key = '', looks = 0, ahead, early = new Map(), most = 0, now = 0, late = -1;
  await page.route('**/api/**', async (r) => {
    const u = new URL(r.request().url()), q = r.request();
    if (u.pathname === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (u.pathname === '/api/session') return r.fulfill(json({ csrf: 'c', next_seq: 4 }));
    if (u.pathname === '/api/site' && site) {
      if (site.coming?.checking && ++looks > 1) { const g = site.coming.generation; site = { ...site, coming: null, last: { generation: g, shown: !end, why: end }, shown: end ? site.shown : { generation: g, names: ['www.example.org'] } }; }
      return r.fulfill(json(site));
    }
    if (u.pathname === '/api/site/begin') {
      begun = new URLSearchParams(q.postData() ?? ''); got = []; looks = 0; early = new Map(); most = now = 0;
      if (begun.get('owner_key') !== key) return r.fulfill(json({ ok: false, refused: 're-authentication failed' }, 403));
      site = { ...site, coming: { generation: Number(begun.get('generation')), size: SIZE, received: 0, checking: false } };
      return r.fulfill(json({ ok: true, id: ID, chunk_max: 2048, ahead, replaced: false }));
    }
    if (u.pathname === '/api/site/chunk') {
      const sum = () => got.reduce((n, b) => n + b.length, 0), off = Number(u.searchParams.get('off'));
      most = Math.max(most, ++now);
      await new Promise((f) => { setTimeout(f, off === late ? 600 : 150); }); // each takes a while, so that those sent together are here together; the others overtake the late one
      now--;
      const have = sum(), b = q.postDataBuffer(), again = ahead && off + b.length <= have;
      if (u.searchParams.get('id') !== ID || q.headers()['x-hq-csrf'] !== 'c' || (off !== have && !again && !(ahead && off > have && off < have + ahead * 2048))) return r.fulfill(json({ ok: false, refused: 'this piece is not the next one' }, 409));
      if (!again) early.set(off, b);
      while (early.has(sum())) { const at = sum(); got.push(early.get(at)); early.delete(at); }
      const received = sum();
      site.coming = { ...site.coming, received };
      if (drop-- === 1) return r.abort('connectionreset'); // it arrived, and its answer is lost
      return r.fulfill(json({ ok: true, received }));
    }
    if (u.pathname === '/api/site/finish') { site = { ...site, coming: { generation: site.coming.generation, checking: true } }; return r.fulfill(json({ ok: true, checking: true })); }
    return r.fulfill(json({}, 404));
  });
  const nav = page.locator('[aria-label="Settings"] >> text=Website');
  await go('/admin/identity', 1200);
  ok(!(await vis(nav)), 'a device without a public website shows nothing of it');

  site = { available: true, most: 33554432, shown: { generation: 3, names: ['www.example.org', 'example.org'] }, coming: null, last: null, servers: { running: 2, places: 64 } };
  key = 'the device password';
  await go('/admin/identity', 1200);
  await nav.click();
  ok(await vis(page.locator('text=Generation 3').first()) && await vis(page.locator('text=www.example.org')), 'what visitors see now: its generation and its names');
  ok(await vis(page.locator('text=Room for 64 visitors at a time. TLS servers running for them: 2.')), 'how many visitors there is room for, and how many servers run');
  const input = page.locator('input[type=file]'), button = page.locator('button:has-text("Upload and show")').first();
  await input.setInputFiles({ name: 'a.zip', mimeType: 'application/zip', buffer: Buffer.alloc(9000) });
  ok(await seen(page.locator('text=This file is not a signed website.'), 5000) && await button.isDisabled(), 'another file is not sent');
  await input.setInputFiles(file(3));
  ok(await seen(page.locator('text=The next one needs a higher number.'), 5000) && await button.isDisabled(), 'the generation that is shown already is not sent again');

  await input.setInputFiles(file(4));
  await button.click(); await t.approve({ key: 'wrong' });
  await page.locator('text=The device did not accept the password, so nothing changed.').waitFor({ timeout: 5000 });
  ok(got.length === 0, 'a wrong password: said in words, and not one piece is sent');

  drop = 2;
  await button.click(); await t.approve({ key });
  await page.locator('text=Generation 4 is checked, and visitors see it now.').waitFor({ timeout: 15000 });
  ok(begun.get('generation') === '4' && begun.get('size') === String(SIZE) && Buffer.concat(got).equals(file(4).buffer), 'every byte arrives once and in order, also when the answer to one piece is lost');
  ok(most === 1, `a device that takes one piece after the other gets no more at a time (${most})`);

  [ahead, drop, late] = [8, 3, 2048];
  await input.setInputFiles(file(6));
  await button.click(); await t.approve({ key });
  await page.locator('text=Generation 6 is checked, and visitors see it now.').waitFor({ timeout: 15000 });
  ok(most > 2 && most <= 4 && Buffer.concat(got).equals(file(6).buffer), `one that takes eight gets several at a time (${most}), and every byte once, when one is late and one answer is lost`);
  ok(await vis(page.locator('p:text-is("Generation 6")')), 'the new generation stands at the top');

  end = 'it is not signed with the key for websites';
  await input.setInputFiles(file(7));
  await button.click(); await t.approve({ key });
  await page.locator(`text=The device did not accept it: ${end}. Visitors still see the website from before.`).waitFor({ timeout: 15000 });
  ok(await vis(page.locator('p:text-is("Generation 6")')), 'refused after the check: the device says why, and the one from before stays');

  site = { ...site, available: false };
  await go('/admin/identity', 1200); await nav.click();
  ok(await vis(page.locator('text=This machine cannot take a website now')) && !(await vis(input)), 'a machine that cannot take one says so instead of offering it');
}
