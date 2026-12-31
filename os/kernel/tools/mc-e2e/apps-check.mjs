// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// ADR 0095 in a real browser, for tools/mc-e2e.sh with the bench feature `apps`: a signed-in owner puts a program on the
// device, agrees to its rights and opens its page in a frame of the real Mission Control page, over HTTPS. The program is
// el0-apptest. What the page tries is what a hostile program would try.
//   node apps-check.mjs <https base> <owner key> <package.hqw>
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const [base, token, file] = process.argv.slice(2);
const pkg = readFileSync(file);
const sha = createHash('sha256').update(pkg).digest('hex');
const browser = await chromium.launch({
  args: [`--ignore-certificate-errors-spki-list=${process.env.MC_E2E_SPKI}`, `--host-resolver-rules=MAP heqk.local ${process.env.MC_E2E_MAP_IP ?? '127.0.0.1'}`],
});
const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
const page = await context.newPage();
page.setDefaultTimeout(60000);
let fails = 0;
const check = (ok, what, seen) => { console.log(`    ${ok ? 'ok ' : 'BAD'} ${what}${ok || seen === undefined ? '' : `: ${JSON.stringify(seen)}`}`); if (!ok) fails++; };

const signIn = async (p) => {
  await p.goto(`${base}/login`, { waitUntil: 'load' });
  await p.fill('input[name=token]', token);
  await Promise.all([p.waitForURL(`${base}/`), p.click('button[type=submit]')]);
};
await signIn(page);

// The owner's side, with the requests that Mission Control's own page would send.
const post = (path, body, type, p = page) => p.evaluate(async ([path, body, type]) => {
  const csrf = (await (await fetch('/api/session')).json()).csrf;
  const r = await fetch(path, { method: 'POST', headers: { 'X-HQ-CSRF': csrf, 'Content-Type': type }, body: Array.isArray(body) ? new Uint8Array(body) : body });
  return { status: r.status, ...(await r.json()) };
}, [path, body, type ?? 'application/x-www-form-urlencoded']);
const form = (o) => new URLSearchParams(o).toString();
const list = () => page.evaluate(async () => (await fetch('/api/apps')).json());

const none = await list();
check(none.available === true && none.apps.length === 0, 'the device can take programs and has none', none);
const begun = await post('/api/apps/begin', form({ size: pkg.length, sha256: sha, owner_key: token }));
let got = 0;
while (begun.ok && got < pkg.length) {
  const r = await post(`/api/apps/chunk?id=${begun.id}&off=${got}`, [...pkg.subarray(got, got + begun.chunk_max)], 'application/octet-stream');
  if (!r.ok) { check(false, 'a piece of the package', r); break; }
  got = r.received;
}
const put = await post('/api/apps/finish', form({ id: begun.id }));
const name = put.name;
check(put.ok && put.state === 'waits', `a package of ${pkg.length} bytes came in and waits for the owner's yes`, [begun, put]);
const asks = (await list()).apps[0]?.asks;
check(asks?.package === sha && asks.rights.web_kib === 8 && asks.rights.store_kib === 64 && asks.rights.timer_s === 10, 'the owner sees what it asks for: a page, 64 KiB of its own, a call every 10 s', asks);
check((await post('/api/apps/open', form({ name }))).status === 404, 'before the yes it has no page');
const yes = await post('/api/apps', form({ name, op: 'agree', package: sha, owner_key: token }));
check(yes.ok && yes.state === 'runs', 'with the yes it runs, without a restart', yes);
const open = await post('/api/apps/open', form({ name }));
check(open.ok && /^\/app\/[a-z-]+\/[0-9a-f]{32}\/$/.test(open.path), 'its page has an address for this sign-in only', { ...open, path: undefined });

// In a frame of the real page, under the real page's own policy.
const frameOf = async (path) => {
  await page.evaluate((src) => {
    document.querySelector('#app-frame')?.remove();
    const f = document.createElement('iframe');
    f.id = 'app-frame';
    f.width = 600; f.height = 300;
    f.src = src;
    document.body.prepend(f);
    return new Promise((done) => { f.onload = done; setTimeout(done, 20000); });
  }, path);
  return (await page.$('#app-frame')).contentFrame();
};
let f = await frameOf(`${open.path}page`);
await f.waitForFunction(() => document.querySelector('#a')?.textContent !== '', null, { timeout: 20000 }).catch(() => {});
const shown = await f.evaluate(() => [document.querySelector('h1')?.textContent, document.querySelector('#a')?.textContent]);
check(shown[0] === 'Hello' && shown[1] === 'G/echo/from-its-script', 'its page shows in Mission Control, its script runs and calls the program', shown);
await page.screenshot({ path: `${process.env.MC_E2E_SHOTS || '/tmp'}/mc-e2e-app.png` });

const refused = [];
page.on('requestfailed', (r) => refused.push([new URL(r.url()).pathname, r.failure()?.errorText]));
const tried = await f.evaluate(async (base) => {
  const said = (fn) => { try { const v = fn(); return v === null ? 'null' : `got ${typeof v}`; } catch (e) { return e.name; } };
  const asked = async (url, how) => { try { return `got ${(await fetch(url, how)).status}`; } catch (e) { return e.name; } };
  return {
    origin: self.origin,
    parent: said(() => parent.document.title),
    cookie: said(() => document.cookie),
    storage: said(() => localStorage),
    window: said(() => window.open(`${base}/`)),
    top: said(() => { top.location.href = 'https://example.com/'; }),
    read: await asked(`${base}/api/session`, { credentials: 'include' }),
    write: await asked(`${base}/api/apps`, { method: 'POST', mode: 'no-cors', credentials: 'include', body: 'op=off' }),
    outside: await asked('https://example.com/', { mode: 'no-cors' }),
    own: await asked('echo/mine', { method: 'POST', body: 'x' }),
  };
}, base);
check(tried.origin === 'null', 'the page is a stranger: it has no origin', tried.origin);
check(tried.parent === 'SecurityError' && tried.top !== 'got undefined' && new URL(page.url()).origin === base, 'it reads nothing of Mission Control and cannot lead it away', [tried.parent, tried.top, page.url()]);
check(tried.cookie === 'SecurityError' && tried.storage === 'SecurityError' && tried.window === 'null', 'no cookies, no stored data, no window of its own', tried);
check(tried.read === 'TypeError' && tried.write === 'TypeError' && tried.outside === 'TypeError', 'it cannot ask Mission Control or anybody outside', tried);
check(tried.own === 'got 200', 'it can ask its own program', tried.own);
check((await list()).apps[0]?.state === 'runs' && refused.length === 0 | refused.every(([, e]) => /csp|BLOCKED/i.test(e ?? '')), 'nothing of that changed the device', refused);

// What it keeps, and its clock (rights Store and Timer).
const ask = (fr, path) => fr.evaluate(async (p) => { try { const r = await fetch(p); return r.ok ? await r.text() : `status ${r.status}`; } catch (e) { return e.name; } }, path);
const kept = [await ask(f, 'get/a'), await ask(f, 'put/a/x'), await ask(f, 'get/a')];
check(kept.join() === '1--,3--,0xx', 'a block is empty, is written, and comes back', kept);
let clock = '';
for (let i = 0; i < 40 && !clock.startsWith('0'); i++) { clock = await ask(f, 'get/p'); await page.waitForTimeout(1000); }
check(clock[0] === '0' && clock.charCodeAt(1) >= 1 && clock.charCodeAt(2) === 1, 'its clock called it by itself, and told it the time', [...clock].map((c) => c.charCodeAt(0)));

// Outside the frame, and in another browser.
const tab = await context.newPage();
const direct = await tab.goto(base + open.path);
check(direct.status() === 403, 'its address opens only inside Mission Control', direct.status());
await tab.close();
// The address is the key, since the page has no cookie. It ends with the sign-in it was made for, and only that one's.
const second = await (await browser.newContext()).newPage();
await signIn(second);
const status = (path) => second.evaluate(async (p) => (await fetch(p)).status, path);
const theirs = (await post('/api/apps/open', form({ name }), undefined, second)).path;
const seen = [await status(theirs), await status(theirs.replace(/[0-9a-f]{32}/, '5'.repeat(32)))];
await second.evaluate(async () => { const { csrf } = await (await fetch('/api/session')).json(); await fetch('/api/logout', { method: 'POST', headers: { 'X-HQ-CSRF': csrf } }); });
seen.push(await status(theirs), await ask(f, 'get/a'));
check(seen.join() === '200,404,404,0xx', 'a made-up address opens nothing; an address ends when that sign-in ends, and no other', seen);

// Off and on: what it kept is still there. Away: the open page ends.
const ops = [];
for (const op of ['off', 'on']) ops.push((await post('/api/apps', form({ name, op, owner_key: token }))).state);
const old = await ask(f, 'get/a');
const again = await post('/api/apps/open', form({ name }));
f = await frameOf(`${again.path}page`);
const still = await ask(f, 'get/a');
check(ops.join() === 'off,runs' && old !== '0xx' && still === '0xx', 'switched off and on: the open page ends, a new one opens, and what it kept is there', [ops, old, still]);
const gone = await post('/api/apps', form({ name, op: 'remove', owner_key: token }));
const after = [gone.state, await ask(f, 'get/a'), (await list()).apps.length];
check(after[0] === 'gone' && after[1] !== '0xx' && after[2] === 0, 'taken away: its page ends and the device has no program', after);
await browser.close();
console.log(`    apps: ${fails ? `${fails} BAD` : 'all ok'}`);
process.exit(fails ? 1 : 0);
