// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// What is held, isolated or paused now names the device and not only its address (`/api/actions` has addresses only):
//  - on Shield, Protect, Mission Control and in the audit of Administration, and in the question before an isolation ends;
//  - the record of past actions names a hardware address, and never an address: nobody knows who had it then;
//  - New devices: the round button stands beside the first line of its choice.
export default async function (t) {
  const { page, ok, go, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000), sent = [], MAC = '02:00:00:00:00:07';
  const aud = (kind, target) => ({ session: '1a2b3c4d', kind, target, ttl_s: 3600, ok: true, result: 'done', reason: 'test' });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/devices') return r.fulfill(json({ count: 2, devices: [
      { id: 'd1', ip: '10.66.0.7', mac: MAC, first_seen: now - 600, last_seen: now, source: 'dhcp', policy: 'full', label: 'Kitchen camera' },
      { id: 'd2', ip: '10.66.0.8', mac: '02:00:00:00:00:08', first_seen: now - 600, last_seen: now, source: 'dhcp', policy: 'full', label: 'Living room TV' }] }));
    if (p === '/api/dns') return r.fulfill(json({ lists: { blocked_domains: 1, allowed_domains: 0, block_file: 'loaded', allow_file: 'none', signed: true, generation: 1, skipped_lines: 0, truncated: 0, refused: null },
      policy: { encrypted_dns: 'block', private_relay: 'report' }, counters: { allowed: 0, blocked: 0, unparsable: 0 }, top_blocked: [], clients: [], recent: [], recent_count: 0 }));
    if (p === '/api/actions/revoke' && m === 'POST') { sent.push(Object.fromEntries(new URLSearchParams(r.request().postData() ?? ''))); return r.fulfill(json({ ok: true })); }
    if (p === '/api/actions') return r.fulfill(json({ active: [{ id: 5, kind: 'isolate', target: MAC, expires_in_s: 1800 }, { id: 6, kind: 'hold_ip', target: '10.66.0.8', expires_in_s: 1800 }, { id: 7, kind: 'shield_allow', target: 'cdn.example', expires_in_s: 60 }],
      audit: [aud('isolate', MAC), aud('hold_ip', '10.66.0.8')] }));
    if (p === '/api/owner-rules') return r.fulfill(json({ persistent: true, journal: { records: 0, damaged: false, full: false }, rules: [], refused: [] }));
    if (p === '/api/new-devices') return r.fulfill(json({ setting: 'full', journal_damaged: false, journal_rollback: false, devices_file_refused: false, warning: null, waiting: [] }));
    return r.fulfill(json({}, 404));
  });
  const text = (loc) => loc.allInnerTexts().then((l) => l.join(' ').replace(/\s+/g, ' '));

  await go('/network/dns', 800);
  const rows = page.locator('.shield-list-row'), isolated = rows.filter({ hasText: 'End now' }).filter({ hasText: MAC });
  ok(await seen(isolated.filter({ hasText: 'Kitchen camera' }), 8000), 'Shield: the isolated device by its name, with its hardware address');
  ok(/Living room TV · 10\.66\.0\.8/.test(await text(rows.filter({ hasText: 'End now' }))) && /· cdn\.example/.test(await text(rows)), 'Shield: the address that is held, by the device that has it now; a domain as it is');
  const log = await text(page.locator('[aria-label="Audit log, newest first"]'));
  ok(/Kitchen camera · 02:00/.test(log) && /10\.66\.0\.8/.test(log) && !/Living room/.test(log), 'Shield, past actions: a hardware address has its name, an address stays alone');
  await isolated.locator('button').click();
  ok(await seen(page.locator('#approve-body', { hasText: 'Kitchen camera' }), 3000), 'the question before it ends names the device');
  await t.approve({});
  ok(await seen(page.locator('[role=status]', { hasText: 'Ended isolate on Kitchen camera' }), 4000) && sent.length === 1 && sent[0].id === '5', 'ended: said with the name, and sent by its number');

  await go('/protect/firewall', 800); await page.click('.tab:has-text("Enforcement")');
  ok(await seen(page.locator('[aria-label="Actions in force"]', { hasText: 'Kitchen camera · 02:00' }), 5000), 'Protect: by its name');
  await go('/admin/identity/#audit', 1000);
  const admin = page.locator('.pcard', { hasText: 'Actions (accepted and refused)' });
  ok(await seen(admin.filter({ hasText: 'Kitchen camera' }), 5000) && !/Living room/.test(await text(admin)), 'Administration, the record: the same rule');

  await go('/network/zones', 1000);
  const card = page.locator('section[aria-label="New devices"]');
  await card.locator('button', { hasText: 'Change this' }).click();
  const radio = card.locator('input[type=radio]').first();
  ok(await seen(radio, 5000), 'New devices: the choices are open');
  const off = await radio.evaluate((e) => { const range = document.createRange(); range.selectNodeContents(e.nextElementSibling); const first = range.getClientRects()[0], b = e.getBoundingClientRect(); return Math.abs((b.top + b.bottom) / 2 - (first.top + first.bottom) / 2); });
  ok(off <= 5, `New devices: the round button stands beside the first line of its choice (${off.toFixed(1)} px)`);
}
