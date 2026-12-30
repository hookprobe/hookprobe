// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Settings must never lose what the device has: a fixed address or PPPoE line, a firewall, a destination for alerts.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const WAN = { up: true, mode: 'static', ip: '192.0.2.10', gateway: '192.0.2.1', vlan: 0, clients: 2 };
  const TYPES = [{ type: 'wan', cap: 512, generation: 2, source: 'store', applies: 'next_boot' }, { type: 'wifi', cap: 512, generation: 3, source: 'store', applies: 'next_boot' }, { type: 'policy', cap: 512, generation: 1, source: 'store', applies: 'next_boot' }];
  let st = {};
  const reset = (over = {}) => { st = { wan: WAN, networkAfter: 0, config: { state: 'none', generation: 0, floor: 0, sections: { wan: { present: false }, wifi: { present: false }, policy: { present: false } }, wan_keys: null, wifi_keys: null, policy_text: null }, types: TYPES, posts: [], ...over }; };
  reset();
  await page.route('**/api/**', async (r) => {
    const u = new URL(r.request().url()), p = u.pathname, m = r.request().method();
    if (m === 'POST') st.posts.push(p);
    if (st.answer?.[p] && m === 'POST') { const a = st.answer[p](r); if (a) return a; }
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids', 'wan', 'wifi_ap', 'segmentation'] }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/network') { await new Promise((f) => setTimeout(f, st.networkAfter)); return r.fulfill(json({ available: true, wan: st.wan, wifi: { ssid: 'Popescu-Home', channel: 6, width_mhz: 20, security: 'WPA3', source: 'file' }, ...(st.management ? { management: st.management } : {}) })); }
    if (p === '/api/config') return r.fulfill(json(st.config));
    if (p === '/api/anchor') return r.fulfill(json({ vendor_key: null, owner_key: null, owner_enrolled: false, owner_generation: 0, config_files_verified_by: 'none', can: 'enroll', device_id: null }));
    if (p === '/api/upload' && m === 'GET') return r.fulfill(json({ store: true, chunk_max: 16384, recent: [], in_flight: st.inFlight ?? null, types: st.types }));
    if (p === '/api/alert-hook') return r.fulfill(json({ configured: true, target: '10.0.0.20:8080', format: 'gotify', path: '/message', min_severity: 3, sent: 4, failed: 0, held_back: 0, queued: 0, last_status: 200, max_per_hour: 20 }));
    if (p === '/api/detections') return r.fulfill(json({ detections: st.detections ?? [] }, st.detections === null ? 503 : 200));
    if (p === '/api/tls') return r.fulfill(json({ hellos: 0, clients: [] }));
    if (p === '/api/intel') return r.fulfill(json({ ioc: { file: 'loaded', ipv4_prefixes: 10, domains: 5, signed: true, generation: 7, mode: 'detect' }, shield: {} }));
    if (p === '/api/devices') return st.devices ? r.fulfill(json({ devices: st.devices })) : r.fulfill(json({}, 503));
    if (p === '/api/owner-rules') return r.fulfill(json(m === 'POST' ? { ok: true, seq: 7, before: 'full_access', after: 'quarantine' } : { persistent: true, rules: st.rules ?? [] }));
    return r.fulfill(json({}, 404));
  });
  const wanFile = () => page.locator('aside[aria-label="Draft file"] pre').innerText();

  // Advanced: a fixed address, no bundle, and a network answer that comes last.
  reset({ networkAfter: 1200 });
  await go('/network/wan/advanced', 500);
  await page.locator('label:has-text("ISP VLAN") input[type=checkbox]').check();
  await page.waitForTimeout(1600);
  let f = await wanFile();
  ok(/mode=static/.test(f) && /ip=192\.0\.2\.10\/24/.test(f) && /gw=192\.0\.2\.1/.test(f), 'Advanced: the draft starts from the fixed address of today, also when the network answers late');
  ok(/^vlan=/m.test(f), 'Advanced: what was changed meanwhile stays');
  await page.click('.tab:has-text("Firewall")'); await page.waitForTimeout(300);
  const send = page.locator('button:has-text("Review and sign")');
  ok(await send.isDisabled() && await vis(page.locator('text=These rules are only an example')), 'Advanced: the example firewall cannot be signed as it stands');
  await page.locator('input[aria-label="Port"]').first().fill('8443');
  ok(await send.isEnabled(), 'Advanced: a changed one can');

  // Setup over a line that it cannot rebuild, and over a PPPoE login.
  reset();
  await go('/setup', 1500); await page.click('button:has-text("Start")');
  ok(await vis(page.locator('text=Setup cannot keep a fixed internet address')) && !(await vis(page.locator('button:has-text("Yes, use it")'))) && await vis(page.locator('a:has-text("Open Advanced settings")')), 'Setup: a fixed address is not offered as "Yes, use it"');
  await page.click('button:has-text("Use automatic instead")');
  ok(await vis(page.locator('button:has-text("Continue with automatic")')), 'Setup: the owner may still choose automatic');
  reset({ wan: { ...WAN, mode: 'pppoe', vlan: 7 } });
  await go('/setup', 1500); await page.click('button:has-text("Start")');
  ok(await vis(page.locator('input[placeholder="from your ISP letter"]')) && !(await vis(page.locator('button:has-text("Yes, use it")'))) && await page.locator('button:has-text("Continue")').isDisabled(), 'Setup: a PPPoE line asks for its login again');
  ok(await vis(page.locator('text=VLAN 7 is kept')), 'Setup: and keeps the VLAN of the provider');

  // The Wi-Fi sheet over a firewall that the device did not send.
  reset({ types: [...TYPES, { type: 'config', cap: 16384, generation: 9, source: 'upload', applies: 'live' }], config: { state: 'committed', generation: 9, floor: 9, sections: { wan: { present: true }, wifi: { present: true }, policy: { present: true } }, wan_keys: { mode: 'dhcp' }, wifi_keys: { ssid: 'Popescu-Home', security: 'wpa2', psk_set: true }, policy_text: null } });
  await go('/network/wan', 1500);
  await page.locator('section[aria-label="Wi-Fi"] button:has-text("Change password")').click(); await page.waitForTimeout(400);
  ok(await vis(page.locator('text=did not send its firewall settings')), 'Wi-Fi password: refused with the reason when the firewall in force would be lost');
  await go('/network/wifi', 1500);
  await page.click('button:has-text("Review and apply live")'); await page.waitForTimeout(300);
  ok(await vis(page.locator('text=did not send its firewall settings in force')), 'Advanced: the same check before a bundle is sent');

  // Alerts: "Change" starts from the destination in force.
  reset();
  await go('/automate/playbooks', 1500);
  await page.locator('section[aria-label="Notifications"] button:has-text("Change")').click(); await page.waitForTimeout(300);
  const drawer = page.locator('[role=dialog]', { hasText: 'Alert destination' });
  ok(await drawer.locator('label:has-text("Server address") input').inputValue() === '10.0.0.20' && await drawer.locator('label:has-text("Port") input').inputValue() === '8080' && await drawer.locator('label:has-text("Path") input').inputValue() === '/message'
    && await drawer.locator('button[aria-pressed="true"]').allInnerTexts().then((x) => x.join()) === 'gotify,medium', 'Alerts: the form holds the destination in force');
  await drawer.locator('label:has-text("Secret") input').fill('a secret of 16 characters');
  const save = page.locator('button:has-text("Save (device password)")');
  ok(await save.isEnabled(), 'Alerts: with the secret typed again it can be saved');
  await drawer.locator('label:has-text("Server address") input').fill('999.1.1.1');
  ok(await save.isDisabled(), 'Alerts: 999.1.1.1 is no address');

  // Intelligence: a hit on the blocklist, then no answer at all.
  const row = (rule_id, dst) => ({ id: `det:${rule_id}`, ts: Math.floor(Date.now() / 1000), rule_id, rule_msg: 'Blocklisted IP', category: 'ioc_match', severity: 2, src_ip: '10.0.0.7', dst_ip: dst, dst_port: 443 });
  reset({ detections: [row(1200302, '203.0.113.66')] });
  await go('/intelligence/cves', 1500);
  ok(await vis(page.locator('text=Matched on this network · 1')) && await vis(page.locator('text=203.0.113.66')), 'Intelligence: a blocklisted address the device saw is listed');
  reset({ detections: null });
  await go('/intelligence/cves', 1500);
  ok(!(await vis(page.locator('text=That is good news'))) && await vis(page.locator('text=Not known yet')), 'Intelligence: no good news without an answer');

  // My Network: a list that does not come, and a move.
  const cam = { id: 'dev:1', ip: '10.0.0.7', mac: '02:00:00:00:00:07', hostname: 'camera', policy: 'full_access', first_seen: 1, last_seen: Math.floor(Date.now() / 1000), active: true };
  reset({ devices: null });
  await go('/network/zones', 1200);
  ok(await vis(page.locator('text=Cannot read the device list')) && !(await vis(page.locator('text=No devices have joined yet'))), 'My Network: a failed read is not "no devices"');
  st.devices = [cam];
  ok(await seen(page.locator('.dev-name', { hasText: 'camera' }), 13000), 'My Network: the list is read again by itself');
  await page.locator('.dev-btn', { hasText: 'camera' }).click(); await page.waitForTimeout(300);
  await page.locator('[aria-label="Move to zone"] button', { hasText: 'Quarantine' }).click(); await page.waitForTimeout(500);
  st.answer = { '/api/owner-rules': () => { st.devices = [{ ...cam, policy: 'quarantine' }]; st.rules = [{ seq: 7, kind: 'device_policy', target: cam.mac, value: 'quarantine', effective: true }]; return null; } };
  await page.click('.plan-diff button:has-text("Approve")'); await t.approve({ reason: 'test', key: 'k' });
  ok(await seen(page.locator('section[aria-label="Quarantine"] .dev-name', { hasText: 'camera' }), 4000), 'My Network: a moved device stands in its new zone at once');

  // A change that was stored, and whose read-back never came.
  st.answer = { '/api/owner-rules': () => null }; st.rules = [];
  await page.locator('[aria-label="Move to zone"] button').first().click(); await page.waitForTimeout(500);
  const approve = page.locator('.plan-diff button:has-text("Approve")');
  await approve.click(); await t.approve({ reason: 'test', key: 'k' });
  ok(await seen(page.locator('.plan-diff-status', { hasText: 'Not confirmed. The device took the change' }), 9000) && !(await vis(page.locator('text=Nothing new was applied'))), 'Change plan: a stored change is not reported as "nothing applied"');
}
