// Mission Control UI suite runner — see run.sh. Usage: node run.mjs <playwright node_modules> <base url> [spec…]
// Live mode (UI_LIVE_TOKEN set, called by os/kernel/tools/mc-e2e.sh): runs specs/live/*.mjs against a real
// heqk device, signing in with the owner key first. Live specs must be read-only (the e2e run continues).
// UI_JOBS=n: n specs at a time, each in a browser context of its own (a spec mostly waits for the page). Default 1. Always
// 1 against a device: it has one owner session and its specs may depend on the order.
// Metal mode (UI_SPEC_DIR=specs/metal + UI_LIVE_TOKEN): the change journeys, opt-in, see specs/metal/README.
import { execFileSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const [pwDir, base, ...only] = process.argv.slice(2);
const here = dirname(fileURLToPath(import.meta.url));
const { chromium } = await import(pathToFileURL(join(pwDir, 'playwright', 'index.mjs')).href);
const shots = process.env.UI_SHOTS || '';
const token = process.env.UI_LIVE_TOKEN || '';
// UI_SPEC_DIR=specs/metal: opt-in specs that CHANGE the device (run by the heqk session in a metal batch, never in g3).
const dir = join(here, process.env.UI_SPEC_DIR || (token ? 'specs/live' : 'specs'));

const specs = readdirSync(dir).filter((f) => f.endsWith('.mjs')).map((f) => f.replace(/\.mjs$/, '')).sort()
  .filter((s) => only.length === 0 || only.includes(s));
const unknown = only.filter((s) => !specs.includes(s));
if (unknown.length || !specs.length) { console.log(`UI-SUITE: FAIL — no such spec: ${unknown.join(', ') || '(none found)'}`); process.exit(1); }

// hqcfg.py checks a bundle the way the device does, with Python's `cryptography`. Without that package a check of its
// answer is a SKIP on a developer's machine and a FAIL in CI, like a missing tool in gates.sh.
const strict = /^(1|true)$/.test(process.env.CI_STRICT || process.env.CI || '');
let device = true;
try { execFileSync('python3', ['-I', '-c', 'import cryptography'], { stdio: 'ignore' }); } catch { device = false; }

const browser = await chromium.launch();
let fails = 0, passes = 0, skips = 0, absent = 0;
const jobs = token ? 1 : Math.max(1, Number(process.env.UI_JOBS) || 1);
const queue = [...specs];
await Promise.all(Array.from({ length: jobs }, async () => { while (queue.length) await run(queue.shift()); }));

async function run(name) {
  const lines = [];                               // printed together, so two specs never mix their lines
  const say = (s) => (jobs === 1 ? console.log(s) : lines.push(s));
  const { default: spec } = await import(pathToFileURL(join(dir, `${name}.mjs`)).href);
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, acceptDownloads: true, ignoreHTTPSErrors: process.env.UI_INSECURE_TLS === '1' });
  // UI_FAKE_NOW=<ISO time>: the browser's clock starts there and runs on (Playwright clock), so a time-of-day case
  // (e.g. just before midnight, #2699) can be run on purpose. Unset in g3: the real clock.
  if (process.env.UI_FAKE_NOW) await ctx.clock.install({ time: new Date(process.env.UI_FAKE_NOW) });
  const page = await ctx.newPage();
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const open = new Set();   // requests without an answer yet; the event stream never ends, so it does not count
  page.on('request', (r) => { if (r.resourceType() !== 'eventsource') open.add(r); });
  for (const e of ['requestfinished', 'requestfailed']) page.on(e, (r) => open.delete(r));
  page.on('framenavigated', (f) => { if (f === page.mainFrame()) open.clear(); });
  const t = {
    page, base, at: '', device,
    ok(cond, msg) { if (cond) { passes++; say(`  PASS  ${name}: ${msg}`); } else { fails++; say(`  FAIL  ${name}: ${msg}`); } },
    deviceOk(cond, msg) { if (device || strict) t.ok(cond, msg); else { skips++; say(`  SKIP  ${name}: ${msg} (python3 has no cryptography)`); } },
    // A check on a live device that needs something this device does not have now (a lease, a connection). It is counted and never a PASS.
    // UI_NEEDS_ALL=1, for a run on hardware with clients: then it is a FAIL, so nobody takes such a run for a proof.
    notHere(msg) { if (process.env.UI_NEEDS_ALL === '1') t.ok(false, `${msg} (not on this device)`); else { absent++; say(`  ABSENT  ${name}: ${msg} (not on this device)`); } },
    // `settle` counts from the moment the page runs, and answers that are still on their way are waited for. Counted from
    // `load` alone, a busy CI runner needed longer than the fixed time, and a good page failed (main, 2027-01-01).
    async go(path, settle = 900) {
      await page.goto(base + path, { waitUntil: 'load' });
      await page.waitForFunction(() => !document.querySelector('astro-island[ssr]'), null, { timeout: 5000 }).catch(() => {});
      await page.waitForTimeout(settle);
      for (let i = 0; i < 50 && open.size; i++) await page.waitForTimeout(100);
    },
    async shot(file, full = false) { if (shots) await page.screenshot({ path: join(shots, `${name}-${file}.png`), fullPage: full }); },
    async vis(loc) { return loc.first().isVisible().catch(() => false); },
    // vis() that WAITS (up to `timeout` ms) — for results that arrive after slow work, e.g. a 600 000-iteration
    // PBKDF2 backup decrypt, which a fixed sleep raced on slow CI runners (#1257).
    async seen(loc, timeout = 20000) { return loc.first().waitFor({ state: 'visible', timeout }).then(() => true, () => false); },
    // Fill and submit the Approve sheet (store/approve.ts): { reason?, key?, passphrase? }.
    async approve(v = {}) {
      const s = page.locator('.approve-sheet[aria-labelledby="approve-title"]');
      await s.waitFor({ state: 'visible', timeout: 5000 });
      if (v.reason !== undefined) await s.locator('label:has-text("Reason") input').fill(v.reason);
      const pw = s.locator('input[type=password]');
      if (v.key !== undefined) await pw.first().fill(v.key);
      if (v.passphrase !== undefined) { await pw.nth(0).fill(v.passphrase); await pw.nth(1).fill(v.passphrase); }
      await s.locator('button[type=submit]').click();
      await s.waitFor({ state: 'hidden', timeout: 5000 });
    },
  };
  try {
    if (token) {
      await page.goto(base + '/login', { waitUntil: 'load' });
      await page.fill('input[name=token]', token);
      await Promise.all([page.waitForURL((u) => new URL(u).pathname === '/'), page.click('button[type=submit]')]);
    }
    await spec(t);
  } catch (e) {
    fails++;
    say(`  FAIL  ${name}: aborted${t.at ? ` at "${t.at}"` : ''} (${page.url()}) — ${String(e.message || e).split('\n')[0]}`);
    if (shots) await page.screenshot({ path: join(shots, `${name}-ABORT.png`), fullPage: true }).catch(() => {});
  }
  if (errors.length) { fails++; say(`  FAIL  ${name}: page errors — ${errors.join(' | ')}`); }
  await ctx.close();
  if (lines.length) console.log(lines.join('\n'));
}

await browser.close();
console.log(`UI-SUITE${token ? ' (live device)' : ''}: ${fails === 0 ? 'PASS' : 'FAIL'} — ${passes} passed, ${fails} failed${skips ? `, ${skips} skipped: python3 -m pip install cryptography, in a virtual environment` : ''}${absent ? `, ${absent} not on this device` : ''} (${specs.join(', ')})`);
process.exit(Math.min(fails, 100));
