// API contract: the UI and its mocks must use the keys the kernel actually writes. Metal MB28b found the UI reading a
// boolean `live` the device never sends ("applies":"live" is what it writes) — and every spec mock had the same made-up
// key, so hundreds of checks passed against a fiction. This reads the activate reply format from the kernel source.
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..', '..', '..', '..');

export default async function (t) {
  const { ok } = t;
  const http = readFileSync(join(ROOT, 'os/kernel/kernel/src/http.rs'), 'utf8');
  // the activate reply: the write! that carries "applies" (http.rs, /api/upload/activate)
  const line = http.split('\n').find((l) => l.includes('\\"applies\\":') && l.includes('\\"needs_confirm\\":')) ?? '';
  const keys = [...line.matchAll(/\\"([a-z_]+)\\":/g)].map((m) => m[1]);
  ok(['applies', 'needs_confirm', 'window_s'].every((k) => keys.includes(k)) && !keys.includes('live'), `kernel activate reply writes ${keys.join(', ')} (no boolean "live")`);

  const ui = readFileSync(join(ROOT, 'os/mission-control/src/store/packUpload.ts'), 'utf8');
  ok(/a\.applies === 'live'/.test(ui) && /needs_confirm/.test(ui), 'the UI reads "applies" and "needs_confirm" from the activate reply');

  // every mocked activate reply that claims a live apply uses the kernel's shape
  const bad = [];
  for (const f of readdirSync(HERE).filter((x) => x.endsWith('.mjs') && x !== 'api-contract.mjs')) {
    const src = readFileSync(join(HERE, f), 'utf8');
    for (const l of src.split('\n').filter((x) => x.includes("'/api/upload/activate'") && /live/.test(x))) {
      if (!/applies: 'live'/.test(l) || /\blive: true/.test(l)) bad.push(f);
    }
  }
  ok(bad.length === 0, `spec mocks of a live activate use "applies: 'live'" like the kernel${bad.length ? ` (not: ${[...new Set(bad)].join(', ')})` : ''}`);

  // /api/health wifi_driver (ADR 0065; contract agreed with the heqk session 2026-11-15): the keys the kernel writes are the
  // keys the UI parses and the keys the spec mocks use.
  const at = http.indexOf('\\"wifi_driver\\"');
  const block = at >= 0 ? http.slice(at, http.indexOf('\n            }\n', at)) : '';
  const wkeys = [...new Set([...block.matchAll(/\\"([a-z_]+)\\":/g)].map((m) => m[1]))];
  const WANT = ['wifi_driver', 'bus', 'state', 'restarts', 'faults', 'last_fault_ts', 'security', 'full_wipes', 'pmksa_entries'];
  ok(WANT.every((k) => wkeys.includes(k)) && wkeys.every((k) => WANT.includes(k)), `kernel /api/health wifi_driver writes exactly the agreed keys (${wkeys.join(', ') || 'none found'})`);
  ok(/epoch_ms\(bt\) \/ 1000/.test(block), 'kernel wifi_driver last_fault_ts is epoch seconds (or null before the clock syncs)');
  const wd = readFileSync(join(ROOT, 'os/mission-control/src/store/wifiDriver.ts'), 'utf8');
  const read = ['state', 'restarts', 'faults', 'last_fault_ts', 'full_wipes', 'pmksa_entries'].filter((k) => !new RegExp(`\\.${k}\\b`).test(wd));
  ok(read.length === 0 && /o\.bus/.test(wd) && /o\.security/.test(wd), `the UI parses every wifi_driver key${read.length ? ` (missing: ${read.join(', ')})` : ''}`);
  const mock = readFileSync(join(HERE, 'wifi-driver-health.mjs'), 'utf8');
  const mkeys = [...new Set([...mock.matchAll(/\b([a-z_]+):/g)].map((m) => m[1]))].filter((k) => /restarts|faults|last_fault_ts|full_wipes|pmksa_entries|state|bus|security/.test(k));
  ok(mkeys.every((k) => WANT.includes(k)), `wifi_driver mocks use only kernel keys (${mkeys.join(', ')})`);

  // /api/health wifi_heal / wifi_boot (kernel wifiheal.rs): the keys and the boot-fault names the UI maps to text
  const hl = http.split('\n').find((l) => l.includes('\\"wifi_heal\\":{{')) ?? '';
  const hkeys = [...hl.matchAll(/\\"([a-z_]+)\\":/g)].map((m) => m[1]);
  const HWANT = ['wifi_heal', 'state', 'last_class', 'kicks', 'bounces', 'reloads', 'after_wifi_reboot'];
  ok(HWANT.every((k) => hkeys.includes(k)) && /\\"wifi_boot\\":/.test(http), `kernel /api/health writes wifi_heal (${hkeys.join(', ')}) and wifi_boot`);
  const heal = readFileSync(join(ROOT, 'os/kernel/kernel/src/wifiheal.rs'), 'utf8');
  const names = [...heal.matchAll(/BootFault::\w+ => "([a-z-]+)",/g)].map((m) => m[1]);
  const unmapped = names.filter((x) => !wd.includes(`'${x}':`));
  ok(names.length >= 5 && unmapped.length === 0, `the UI has text for every kernel Wi-Fi boot fault (${names.join(', ')})${unmapped.length ? `; missing: ${unmapped.join(', ')}` : ''}`);

  // /api/site (kernel siteapi.rs): the keys the kernel writes are the keys the UI declares
  const site = readFileSync(join(ROOT, 'os/kernel/kernel/src/siteapi.rs'), 'utf8');
  const fn = site.slice(site.indexOf('pub fn render('));
  const skeys = [...new Set([...fn.slice(0, fn.indexOf('\n}\n')).matchAll(/\\"([a-z_]+)\\":/g)].map((m) => m[1]))].sort();
  const view = readFileSync(join(ROOT, 'os/mission-control/src/store/website.ts'), 'utf8');
  const vkeys = [...new Set([...view.slice(view.indexOf('interface WebsiteView'), view.indexOf('\n}\n')).matchAll(/\b([a-z]+)\??:/g)].map((m) => m[1]))].sort();
  ok(skeys.length > 8 && skeys.join() === vkeys.join(), `kernel /api/site writes exactly the keys the UI reads (${skeys.join(', ')} / ${vkeys.join(', ')})`);

  // /api/messages (kernel messages.rs): the same, the states of the key, and the one refusal the page acts on
  const letters = readFileSync(join(ROOT, 'os/kernel/kernel/src/messages.rs'), 'utf8');
  const lf = letters.slice(letters.indexOf('pub fn render('));
  const lkeys = [...new Set([...lf.slice(0, lf.indexOf('\n}\n')).matchAll(/\\"([a-z]+)\\":/g)].map((m) => m[1]))].sort();
  const lv = readFileSync(join(ROOT, 'os/mission-control/src/store/messages.ts'), 'utf8');
  const decl = lv.slice(lv.indexOf('interface MessageRow'), lv.indexOf('export interface Message {')).replace(/\/\*\*.*\*\//g, '');
  const mvkeys = [...new Set([...decl.matchAll(/\b([a-z]+): /g)].map((m) => m[1]))].sort();
  ok(lkeys.length > 8 && lkeys.join() === mvkeys.join(), `kernel /api/messages writes exactly the keys the UI reads (${lkeys.join(', ')} / ${mvkeys.join(', ')})`);
  const states = [...lf.slice(0, lf.indexOf('let session')).matchAll(/=> "([a-z]+)"/g)].map((m) => m[1]);
  ok(states.length === 5 && states.every((x) => decl.includes(`'${x}'`)), `the UI knows every state of the key (${states.join(', ')})`);
  const refusal = letters.match(/pub const OTHER_KEY: &str = "([^"]+)"/)?.[1];
  ok(!!refusal && lv.includes(`OTHER_KEY = '${refusal}'`), 'the refusal that asks for the former password is the same sentence on both sides');
}
