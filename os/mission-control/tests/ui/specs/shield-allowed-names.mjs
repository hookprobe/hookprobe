// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Shield, a name that is let through for an hour (the device keeps its hash only, and sends `domain#<hash>`):
//  - "Temporary actions" and the record of past actions say the name, as long as a lookup shows it;
//  - a name that no lookup shows any more stays a hash, with the reason that was given for it, so two of them can be told apart;
//  - a name that the list marks as malware or phishing has no "Allow 1 h", because the device goes on blocking it.
/** FNV-1a, 64 bits: `domain_hash` in os/kernel/kernel/src/actionapi.rs. */
const fnv = (name) => [...Buffer.from(name)].reduce((h, b) => BigInt.asUintN(64, (h ^ BigInt(b)) * 0x100000001b3n), 0xcbf29ce484222325n).toString(16).padStart(16, '0');

export default async function (t) {
  const { page, ok, go, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000), sent = [];
  const SHOP = `domain#${fnv('pay.example')}`, GONE = `domain#${fnv('old.example')}`;
  const at = (k, name, verdict, more = {}) => ({ ts: now - k, client: '10.66.0.7', qtype: 1, name, verdict, ...more });
  const aud = (target, reason, ok = true) => ({ session: '1a2b3c4d', kind: 'shield_allow', target, ttl_s: 3600, ok, result: ok ? 'done' : 'key', reason });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/devices') return r.fulfill(json({ count: 0, devices: [] }));
    if (p === '/api/dns') return r.fulfill(json({ lists: { blocked_domains: 3, allowed_domains: 0, block_file: 'loaded', allow_file: 'none', signed: true, generation: 1, skipped_lines: 0, truncated: 0, refused: null },
      policy: { encrypted_dns: 'block', private_relay: 'report' }, counters: { allowed: 1, blocked: 4 }, top_blocked: [], clients: [],
      recent: [at(1, 'Pay.Example', 'allow-rule'), at(2, 'ads.example', 'blocked', { category: 'ads', level: 'balanced' }), at(3, 'bad.example', 'blocked', { category: 'malware', level: 'balanced' }), at(4, 'bank.example', 'blocked-cname', { category: 'phishing', level: 'balanced' }), at(5, 'own.example', 'blocked')], recent_count: 5 }));
    if (p === '/api/actions/revoke' && m === 'POST') { sent.push(Object.fromEntries(new URLSearchParams(r.request().postData() ?? ''))); return r.fulfill(json({ ok: true })); }
    if (p === '/api/actions') return r.fulfill(json({ active: [{ id: 3, kind: 'shield_allow', target: SHOP, expires_in_s: 1800 }, { id: 4, kind: 'shield_allow', target: GONE, expires_in_s: 600 }],
      audit: [aud(GONE, 'a try with a wrong password', false), aud(GONE, 'Needed for the tax form'), aud(SHOP, 'The shop cannot take a payment')] }));
    return r.fulfill(json({}, 404));
  });
  await go('/network/dns', 800);
  const active = page.locator('.shield-list-row').filter({ hasText: 'End now' });
  ok(await seen(active.filter({ hasText: 'Pay.Example' }), 8000) && !/domain#/.test(await active.first().innerText()), 'Temporary actions: the name, and not its hash');
  ok((await active.nth(1).innerText()).includes(`${GONE} · "Needed for the tax form"`), 'a name that no lookup shows any more: the reason of the action that was accepted');
  const log = await page.locator('[aria-label="Audit log, newest first"]').innerText();
  ok(/Pay\.Example/.test(log) && log.includes(GONE), 'past actions: by the same rule');
  const row = (name) => page.locator('[aria-label="Recent DNS queries, newest first"] .shield-list-row').filter({ hasText: name });
  const allow = (name) => row(name).getByRole('button', { name: 'Allow 1 h' }).count();
  ok(await allow('ads.example') === 1 && await allow('own.example') === 1 && await allow('Pay.Example') === 0, '"Allow 1 h" where it lets a name through');
  ok(await allow('bad.example') === 0 && await allow('bank.example') === 0, 'no "Allow 1 h" at malware and phishing');
  ok((await row('bad.example').innerText()).includes('Stays blocked: your list marks it as malware.') && (await row('bank.example').innerText()).includes('Stays blocked: your list marks it as phishing.'), 'and the reason is said');
  await active.first().locator('button').click();
  ok(await seen(page.locator('[role=status]', { hasText: 'Ended shield allow on Pay.Example.' }), 4000) && sent.length === 1 && sent[0].id === '3', 'ended: said with the name, and sent by its number');
}
