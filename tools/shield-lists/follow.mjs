// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Opens each site once in one headless Firefox with a new profile and writes down which outside names it calls. It clicks nothing, accepts nothing, logs in nowhere.
//   node follow.mjs FIREFOX PROFILE_DIR GATE_PORT CONTROL_PORT OUT.jsonl < sites       (names, one a line; through gate.py)
// A line a request: site, host, destination, status, type, bytes, sums of long cookie values that were sent and set (never the values).
import { spawn } from 'node:child_process'; import fs from 'node:fs'; import { createHash } from 'node:crypto';
const [ff, dir, gate, ctl, out] = process.argv.slice(2); const sites = fs.readFileSync(0, 'utf8').split('\n').map((x) => x.trim()).filter(Boolean);
// Only a folder this tool made itself (it holds the marker), an empty one or a new one is used: never wipe somebody's files or real profile.
const mark = dir + '/hookprobe-visit-profile'; if (fs.existsSync(dir) && !fs.existsSync(mark) && (!fs.statSync(dir).isDirectory() || fs.readdirSync(dir).length)) { console.error(`${dir} exists and is not a profile this tool made; nothing was touched`); process.exit(2); }
fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(mark, '');
const pref = { 'network.proxy.type': 1, 'network.proxy.http': '127.0.0.1', 'network.proxy.http_port': +gate, 'network.proxy.ssl': '127.0.0.1', 'network.proxy.ssl_port': +gate, 'network.proxy.no_proxies_on': '', 'network.trr.mode': 5,
  'network.http.http3.enable': false, 'privacy.trackingprotection.enabled': false, 'privacy.trackingprotection.pbmode.enabled': false, 'network.cookie.cookieBehavior': 0, 'browser.contentblocking.category': 'custom', 'privacy.trackingprotection.fingerprinting.enabled': false, 'privacy.partition.network_state': false,
  'privacy.trackingprotection.cryptomining.enabled': false, 'privacy.trackingprotection.socialtracking.enabled': false, 'datareporting.policy.dataSubmissionEnabled': false, 'toolkit.telemetry.enabled': false, 'app.update.enabled': false, 'browser.shell.checkDefaultBrowser': false, 'media.volume_scale': '0.0', 'network.dns.disablePrefetch': true, 'browser.safebrowsing.update.enabled': false };
fs.writeFileSync(dir + '/user.js', Object.entries(pref).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n'));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
// the browser gives 0 where it does not know: the server's own Content-Length first, then the bytes received, else -1
const size = (r) => { const l = (r.headers || []).find((h) => h.name.toLowerCase() === 'content-length'); return l ? +l.value.value : r.bytesReceived || r.bodySize || r.content?.size || -1; };
const tab = new Map(), w = fs.createWriteStream(out), sum = (v) => createHash('sha256').update(v).digest('hex').slice(0, 16), ids = (l) => l.filter((v) => v && v.length >= 10).map(sum);
const state = {};
// A headless Firefox stops answering after some 25 busy pages: a fresh start every 15 sites, the same profile, so lasting cookies stay.
async function batch(list) {
  const p = spawn(ff, ['--headless', '--no-remote', '--profile', dir, '--remote-debugging-port', ctl], { stdio: 'ignore' }); const gone = new Promise((r) => p.once('exit', r)); tab.clear();
  let ws; for (let i = 0; i < 40 && !ws; i++) { await wait(500); ws = await new Promise((r) => { const x = new WebSocket(`ws://127.0.0.1:${ctl}/session`); x.onopen = () => r(x); x.onerror = () => r(null); }); }
  if (!ws) { p.kill('SIGKILL'); await gone; return; }
let id = 0; const open = new Map(); ws.onmessage = (e) => { const m = JSON.parse(e.data); if (open.has(m.id)) { open.get(m.id)(m); open.delete(m.id); return; }
  if (m.method === 'browsingContext.contextCreated' && m.params.parent) tab.set(m.params.context, tab.get(m.params.parent));
  if (m.method !== 'network.responseCompleted') return; const { request: q, response: r, context: c } = m.params; let host; try { host = new URL(q.url).hostname; } catch { return; }
  const set = (r.headers || []).filter((h) => h.name.toLowerCase() === 'set-cookie').flatMap((h) => (h.value.value || '').split('\n')).map((v) => v.split(';')[0].split('=').slice(1).join('='));
  if (tab.get(c)) w.write(JSON.stringify([tab.get(c), host, q.destination || q.initiatorType || '', r.status, (r.mimeType || '').split(';')[0], size(r), ids((q.cookies || []).map((k) => k.value.value)), ids(set)]) + '\n'); };
const call = (method, params, ms = 30000) => new Promise((r) => { const n = ++id; open.set(n, r); ws.send(JSON.stringify({ id: n, method, params })); setTimeout(() => { if (open.delete(n)) r({ type: 'timeout' }); }, ms); });
await call('session.new', { capabilities: {} }); await call('session.subscribe', { events: ['network.responseCompleted', 'browsingContext.contextCreated'] });
  const q = [...list];
  const work = Promise.all(Array.from({ length: 5 }, async () => { while (q.length) { const s = q.shift(); const c = (await call('browsingContext.create', { type: 'tab' }, 8000)).result?.context; if (!c) return;
    tab.set(c, s); const n = await call('browsingContext.navigate', { context: c, url: 'https://' + s + '/', wait: 'complete' }, 15000); await wait(4000);
    const ok = await call('browsingContext.close', { context: c }, 5000); if (ok.type === 'timeout') return; state[s] = n.type === 'error' ? 'error' : n.type === 'timeout' ? 'slow' : 'opened'; } }));
  await Promise.race([work, wait(100000)]); await Promise.race([call('browser.close', {}, 4000), wait(4000)]); await Promise.race([gone, wait(4000)]); if (p.exitCode === null) { p.kill('SIGKILL'); await gone; } await wait(500);
}
for (let round = 0; round < 2; round++) { const left = sites.filter((s) => !state[s]); for (let i = 0; i < left.length; i += 15) await batch(left.slice(i, i + 15)); }
await new Promise((r) => w.end(r)); fs.writeFileSync(out + '.state', JSON.stringify(state, null, 1)); const n = (k) => sites.filter((s) => state[s] === k).length;
console.log(`${sites.length} sites: ${n('opened')} opened, ${n('slow')} still loading after 15 s, ${n('error')} error, ${sites.filter((s) => !state[s]).length} not visited`); process.exit(0);
