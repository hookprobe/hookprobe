// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Places where a page said something else than the device does (found by the brand side on 2027-01-01, read in the kernel):
//  - an address that the scan rule only counts is not shown as acted on, and a time of seconds is not "1 min";
//  - a hold is not offered for an IPv6 source, which the device refuses;
//  - names that did not fit in the lists are said; the log and the page are not the same number;
//  - the sample incident: the device reports, the owner isolates.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });

  for (const path of ['/investigate/incident/?id=INC-0142', '/automate/playbooks', '/mission', '/']) {
    await go(path, 1000);
    ok(!/isolated automatically|isolate it on its own|fixed on its own|handled automatically/i.test(await page.locator('body').innerText()), `sample data, ${path}: nothing says that the device isolated something by itself`);
  }

  const now = Math.floor(Date.now() / 1000);
  const st = { sources: [], truncated: 0, ip: '248.0.0.5' };
  const incident = () => ({ id: `inc:heqk:${st.ip}`, ts: now - 60, title: 'Port scan', device_ip: st.ip, priority: 'High', status: 'open', threat_score: 0.6 });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids', 'wan', 'dns_filter'] }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/enforcement') return r.fulfill(json({ policy: 'observe by default', count: st.sources.length, sources: st.sources }));
    if (p === '/api/actions') return r.fulfill(json({ active: [], audit: [] }));
    if (p === '/api/dns') return r.fulfill(json({
      lists: { blocked_domains: 262144, allowed_domains: 0, block_file: 'loaded', allow_file: 'none', signed: true, generation: 1, skipped_lines: 0, truncated: st.truncated, refused: null },
      policy: { encrypted_dns: 'block', private_relay: 'report', level: 'standard', strict_adult: false }, counters: { allowed: 3 }, top_blocked: [], clients: [], recent: [] }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 1, incidents: [incident()] }));
    if (/^\/api\/incidents\/[^/]+$/.test(p)) return r.fulfill(json({ ...incident(), explanation: { why: 'Many ports', confidence: 0.9, evidence: 1, model: null, related_events: [] }, attack_path: { incident: incident().id, node_count: 0, edge_count: 0, nodes: [], edges: [] } }));
    return r.fulfill(json({}, 404));
  });
  const source = (ip, state, expires_in_s, distinct_ports) => ({ ip, state, reason: 'port scan', distinct_ports, established: 0, expires_in_s });

  st.sources = [source('10.66.0.7', 'watching', 9, 3), source('10.66.0.8', 'watching', 4, 1)];
  await go('/protect/firewall', 1000); await page.click('.tab:has-text("Enforcement")');
  const card = page.locator('section[aria-label="Sources of a port scan"]');
  ok(await seen(card.locator('text=2 other addresses are only counted for this rule. Nothing is done to them.'), 5000) && await vis(card.locator('text=None now.')) && !/10\.66\.0\.7|Watching/.test(await card.innerText()), 'Protect: ordinary devices are not listed as sources of a scan');
  st.sources = [source('10.66.0.7', 'watching', 9, 3), source('203.0.113.9', 'rate_limited', 8, 60), source('203.0.113.10', 'quarantined', 7, 140)];
  await go('/protect/firewall', 1000); await page.click('.tab:has-text("Enforcement")');
  ok(await seen(card.locator('.prow', { hasText: '203.0.113.9' }), 5000) && /Held back · 8 s/.test(await card.locator('.prow', { hasText: '203.0.113.9' }).innerText()) && /Held back · 7 s/.test(await card.locator('.prow', { hasText: '203.0.113.10' }).innerText()), 'Protect: two real sources, with seconds');
  ok(/· 2/.test(await card.locator('.l0-label').innerText()) && await vis(card.locator('text=1 other address is only counted')), 'Protect: the number counts only what the device acts against');

  const shield = () => page.locator('.shield-statline', { hasText: 'longer than this device can hold' });
  await go('/network/dns', 1200);
  ok(await seen(page.locator('text=holds the last 256 lookups, and this page shows the newest 100'), 5000) && await shield().count() === 0, 'Shield: how many the device holds and how many the page shows; nothing about names left out when none were');
  st.truncated = 1200; await go('/network/dns', 1200);
  ok(await seen(shield(), 5000) && /1,200 names were left out/.test((await shield().innerText()).replace(/[.\u202f\u00a0](?=\d{3})/g, ',')), 'Shield: names that did not fit are said');

  const hold = page.locator('button:has-text("Hold source 1 h")');
  for (const path of ['/investigate/queue', `/investigate/incident/?id=${encodeURIComponent('inc:heqk:248.0.0.5')}`]) {
    await go(path, 1500);
    ok(await seen(hold, 5000) && await hold.isDisabled() && await vis(page.locator('[role="note"]', { hasText: 'The device can hold IPv4 addresses only.' })), `${path.split('?')[0]}: no hold for an IPv6 source, with the reason`);
  }
  st.ip = '203.0.113.9'; await go('/investigate/queue', 1500);
  ok(await seen(hold, 5000) && await hold.isEnabled(), 'a hold for an IPv4 source stays');
  await page.unroute('**/api/**');
}
