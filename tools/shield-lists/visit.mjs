// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Opens each site once in a headless Firefox with a new, empty profile, through a local gate (gate.py). It clicks nothing and logs in nowhere.
//   node visit.mjs FIREFOX PROFILE_DIR GATE_PORT CONTROL_PORT OUT.json < sites      (one address a line; VISIT_TEXT=1 keeps the page's text too)
import { spawn } from 'node:child_process'; import fs from 'node:fs';
const [ff, dir, gate, ctl, out] = process.argv.slice(2); const sites = fs.readFileSync(0, 'utf8').split('\n').map((x) => x.trim()).filter(Boolean);
// Only a folder this tool made itself (it holds the marker), an empty one or a new one is used: never wipe somebody's files or real profile.
const mark = dir + '/hookprobe-visit-profile'; if (fs.existsSync(dir) && !fs.existsSync(mark) && (!fs.statSync(dir).isDirectory() || fs.readdirSync(dir).length)) { console.error(`${dir} exists and is not a profile this tool made; nothing was touched`); process.exit(2); }
fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(mark, '');
const pref = { 'network.proxy.type': 1, 'network.proxy.http': '127.0.0.1', 'network.proxy.http_port': +gate, 'network.proxy.ssl': '127.0.0.1', 'network.proxy.ssl_port': +gate, 'network.proxy.no_proxies_on': '', 'network.trr.mode': 5,
  'network.http.http3.enable': false, 'privacy.trackingprotection.enabled': false, 'privacy.trackingprotection.pbmode.enabled': false, 'network.cookie.cookieBehavior': 0, 'browser.contentblocking.category': 'custom', 'privacy.trackingprotection.fingerprinting.enabled': false,
  'privacy.trackingprotection.cryptomining.enabled': false, 'privacy.trackingprotection.socialtracking.enabled': false, 'datareporting.policy.dataSubmissionEnabled': false, 'toolkit.telemetry.enabled': false, 'app.update.enabled': false, 'browser.shell.checkDefaultBrowser': false, 'media.volume_scale': '0.0', 'network.dns.disablePrefetch': true, 'browser.safebrowsing.update.enabled': false };
fs.writeFileSync(dir + '/user.js', Object.entries(pref).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n'));
const p = spawn(ff, ['--headless', '--no-remote', '--profile', dir, '--remote-debugging-port', ctl], { stdio: 'ignore' }); const wait = (ms) => new Promise((r) => setTimeout(r, ms));
let ws; for (let i = 0; i < 60 && !ws; i++) { await wait(500); ws = await new Promise((r) => { const w = new WebSocket(`ws://127.0.0.1:${ctl}/session`); w.onopen = () => r(w); w.onerror = () => r(null); }); }
if (!ws) { p.kill(); throw new Error('browser did not answer'); }
let id = 0; const open = new Map(); ws.onmessage = (e) => { const m = JSON.parse(e.data); if (open.has(m.id)) { open.get(m.id)(m); open.delete(m.id); } };
const call = (method, params, ms = 30000) => new Promise((r) => { const n = ++id; open.set(n, r); ws.send(JSON.stringify({ id: n, method, params })); setTimeout(() => { if (open.delete(n)) r({ type: 'timeout' }); }, ms); });
await call('session.new', { capabilities: {} });
const probe = `(()=>{const v=(e)=>{const r=e.getBoundingClientRect();return r.width>40&&r.height>40};const im=[...document.images].filter(v);const b=document.body;return JSON.stringify({title:document.title.slice(0,90),text:(b?b.innerText:'').replace(/\\s+/g,' ').length,links:document.links.length,images:im.length,broken:im.filter(i=>i.complete&&!i.naturalWidth&&i.currentSrc).length,height:document.documentElement.scrollHeight,state:document.readyState,${process.env.VISIT_TEXT ? 'body:b?b.innerText:"",' : ''}url:location.href.slice(0,120)})})()`;
const res = {}; const q = [...sites];
await Promise.all(Array.from({ length: 6 }, async () => { while (q.length) { const s = q.shift(); const t = Date.now(); const c = (await call('browsingContext.create', { type: 'tab' })).result?.context; if (!c) { res[s] = { error: 'no tab' }; continue; }
  const n = await call('browsingContext.navigate', { context: c, url: s, wait: 'complete' }, 20000); const load = Date.now() - t; await wait(3500);
  const e = await call('script.evaluate', { expression: probe, target: { context: c }, awaitPromise: false }, 8000); let v = {}; try { v = JSON.parse(e.result.result.value); } catch { v = { error: e.type === 'timeout' ? 'timeout' : (n.message || 'no page').slice(0, 120) }; }
  res[s] = { ...v, load, start: t / 1000, end: Date.now() / 1000, nav: n.type === 'error' ? n.message.slice(0, 120) : n.type }; await call('browsingContext.close', { context: c }, 5000); } }));
fs.writeFileSync(out, JSON.stringify(res, null, 1)); p.kill(); await wait(800); process.exit(0);
