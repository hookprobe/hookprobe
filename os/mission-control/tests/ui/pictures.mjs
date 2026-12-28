// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Every page of two builds of Mission Control, pictured at two widths and compared pixel by pixel. See pictures.sh.
// Usage: node pictures.mjs <playwright node_modules> <dist before> <dist after> <out dir>
// A record, not a gate: it says which pages look different, and a person says whether they should.
import { appendFileSync, createReadStream, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, relative } from 'node:path';
import { pathToFileURL } from 'node:url';

const [pwDir, before, after, out] = process.argv.slice(2);
const { chromium } = await import(pathToFileURL(join(pwDir, 'playwright', 'index.mjs')).href);
const SIZES = [[1440, 900], [390, 844]], AT_ONCE = 4;
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json', '.woff2': 'font/woff2' };

const pagesOf = (dist, dir = dist) => readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
  e.isDirectory() ? pagesOf(dist, join(dir, e.name)) : e.name === 'index.html' ? [`/${relative(dist, dir)}${dir === dist ? '' : '/'}`] : []);
const serve = (dist) => new Promise((done) => {
  const srv = createServer((q, r) => {
    const path = decodeURIComponent(new URL(q.url, 'http://x').pathname), file = join(dist, path.endsWith('/') ? `${path}index.html` : path);
    if (!existsSync(file)) { r.writeHead(404); r.end(); return; }
    r.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream' }); createReadStream(file).pipe(r);
  });
  srv.listen(0, '127.0.0.1', () => done({ url: `http://127.0.0.1:${srv.address().port}`, close: () => srv.close() }));
});

/** Runs in the page: how much of two pictures differs, and both side by side. */
async function compare([a, b]) {
  const load = async (d) => { const i = new Image(); i.src = `data:image/png;base64,${d}`; await i.decode(); return i; };
  const [x, y] = await Promise.all([load(a), load(b)]), w = Math.max(x.width, y.width), h = Math.max(x.height, y.height);
  const draw = (i) => { const c = new OffscreenCanvas(w, h).getContext('2d'); c.drawImage(i, 0, 0); return c.getImageData(0, 0, w, h).data; };
  const p = draw(x), q = draw(y); let n = 0, top = h;
  for (let i = 0; i < p.length; i += 4) {
    if (Math.abs(p[i] - q[i]) > 8 || Math.abs(p[i + 1] - q[i + 1]) > 8 || Math.abs(p[i + 2] - q[i + 2]) > 8 || p[i + 3] !== q[i + 3]) { n++; top = Math.min(top, Math.floor(i / 4 / w)); }
  }
  if (!n) return { share: 0 };
  const c = document.createElement('canvas'); c.width = 2 * w + 16; c.height = h;
  const g = c.getContext('2d'); g.drawImage(x, 0, 0); g.drawImage(y, w + 16, 0);
  return { share: n / (w * h), top, png: c.toDataURL('image/png').split(',')[1] };
}

rmSync(out, { recursive: true, force: true }); mkdirSync(out, { recursive: true });
const was = new Set(pagesOf(before)), now = new Set(pagesOf(after)), pages = [...now].filter((p) => was.has(p)).sort();
const [old, cur, browser] = await Promise.all([serve(before), serve(after), chromium.launch()]);
const jobs = SIZES.flatMap(([w, h]) => pages.map((p) => ({ w, h, p }))), changed = [];
await Promise.all(Array.from({ length: AT_ONCE }, async () => {
  const judge = await browser.newPage();
  for (let j = jobs.shift(); j; j = jobs.shift()) {
    const shot = async (site) => {
      const ctx = await browser.newContext({ viewport: { width: j.w, height: j.h }, reducedMotion: 'reduce', timezoneId: 'UTC', locale: 'en-GB' }), g = await ctx.newPage();
      // one stopped clock and no chance, so that only the code can make a difference
      await g.clock.install({ time: new Date('2026-12-28T11:59:59Z') }); await g.clock.pauseAt(new Date('2026-12-28T12:00:00Z'));
      await g.addInitScript(() => { Math.random = () => 0.5; });
      await g.goto(site.url + j.p, { waitUntil: 'load' }); await g.clock.runFor(4000); await g.waitForTimeout(250);
      const png = await g.screenshot({ fullPage: true }); await ctx.close();
      return png.toString('base64');
    };
    let r = { share: 1 };
    for (let look = 0; look < 3 && r.share; look++) {          // the browser rounds a line up or down by chance: keep the closest look
      const x = await judge.evaluate(compare, [await shot(old), await shot(cur)]); if (x.share < r.share) r = x;
    }
    if (r.share) {
      const file = `${j.w}${j.p.replace(/\//g, '_')}.png`;
      writeFileSync(join(out, file), Buffer.from(r.png, 'base64')); changed.push({ ...j, ...r, file });
    }
  }
}));
await browser.close(); old.close(); cur.close();

changed.sort((a, b) => b.share - a.share);
const gone = [...was].filter((p) => !now.has(p)), fresh = [...now].filter((p) => !was.has(p));
const lines = [`Mission Control pictures: ${changed.length} of ${pages.length * SIZES.length} look different.`,
  ...(gone.length ? [`Pages that are gone: ${gone.join(', ')}`] : []), ...(fresh.length ? [`New pages: ${fresh.join(', ')}`] : [])];
const table = changed.length ? ['', '| Page | Width | Changed | First change, from the top |', '|---|---|---|---|',
  ...changed.map((c) => `| \`${c.p}\` | ${c.w} | ${(100 * c.share).toFixed(c.share < 0.001 ? 3 : 1)}% | ${c.top} px |`), '', 'Before and after, side by side: the `pictures` folder of the `gates-g3` artifact.'] : [];
const text = `${[...lines, ...table].join('\n')}\n`;
writeFileSync(join(out, 'pictures.md'), text); console.log(text);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `## Mission Control, before and after\n\n${text}\n`);
