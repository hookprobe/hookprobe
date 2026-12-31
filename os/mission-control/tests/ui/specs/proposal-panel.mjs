// Neuro M8 (doc 57): Investigate's "Proposed plan" on a heqk device, against a mocked API.
//  - a confirmed port scan (class quarantine) from an address gives one proposal: hold it for 1 h, rules 2;
//  - the owner can only shorten the TTL; Approve sends kind/target/ttl and the provenance reason to /api/actions;
//  - an active hold shows "Active" instead of Approve; observe-only evidence keeps "No automated plan proposed yet".
const SCAN = '10.0.2.77', OBS = '10.0.2.2';
const now = Math.floor(Date.now() / 1000);
const incidents = [
  { id: `inc:heqk:${SCAN}`, ts: now, title: `Port scan from ${SCAN} (2 detections)`, device_ip: SCAN, priority: 'Medium', status: 'open', threat_score: 0.6 },
  { id: `inc:heqk:${OBS}`, ts: now - 5, title: `Known C2 port 4444 from ${OBS} (1 detections)`, device_ip: OBS, priority: 'High', status: 'open', threat_score: 0.8 },
];
const detections = [
  { id: 'det:heqk:2', ts: `${now}.100`, rule_id: 1200113, rule_msg: 'Port scan (DROP, quarantine)', category: 'port_scan', severity: 3, mitre: 'T1046', src_ip: SCAN, dst_ip: '10.0.2.15', dst_port: 20101, confidence: '0.9' },
  { id: 'det:heqk:1', ts: `${now - 2}.000`, rule_id: 1200113, rule_msg: 'Port scan (PASS, ratelimit)', category: 'port_scan', severity: 3, mitre: 'T1046', src_ip: SCAN, dst_ip: '10.0.2.15', dst_port: 20051, confidence: '0.7' },
  { id: 'det:heqk:0', ts: `${now - 5}.000`, rule_id: 1200001, rule_msg: 'Known C2 port 4444 (DROP, framedrop)', category: 'signature', severity: 2, mitre: 'T1571', src_ip: OBS, dst_ip: '10.0.2.15', dst_port: 4444, confidence: '0.9' },
];

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const posted = [];
  let active = [];
  await page.route('**/api/**', (r) => {
    const u = new URL(r.request().url()), p = u.pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids', 'wan'] }));
    if (p === '/api/incidents') return r.fulfill(json({ count: incidents.length, incidents }));
    if (p === '/api/detections') return r.fulfill(json({ count: detections.length, detections }));
    if (p === '/api/devices') return r.fulfill(json({ count: 0, devices: [] }));
    if (p === '/api/config') return r.fulfill(json({ envelope: { device_id: '7f3a0c1e9b2d4a6f8e1c0b3d5a7f9e21' } }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'c'.repeat(32), next_seq: 7, max_ttl_s: 86400 }));
    if (p === '/api/actions' && r.request().method() === 'POST') {
      const f = Object.fromEntries(new URLSearchParams(r.request().postData() || ''));
      posted.push({ ...f, csrf: r.request().headers()['x-hq-csrf'] });
      active = [{ id: 1, kind: f.kind, target: f.target, expires_in_s: Number(f.ttl) }];
      return r.fulfill(json({ ok: true, id: 1 }));
    }
    if (p === '/api/actions') return r.fulfill(json({ active, audit: [] }));
    const m = p.match(/^\/api\/incidents\/([^/]+)$/);
    if (m) {
      const row = incidents.find((x) => x.id === decodeURIComponent(m[1])) ?? incidents[0];
      return r.fulfill(json({ ...row, explanation: { why: 'Deterministic rule match.', confidence: 0.9, evidence: 2, model: null, related_events: [] },
        attack_path: { incident: row.id, node_count: 1, edge_count: 0, nodes: [{ id: `ip:${row.device_ip}`, type: 'ip', label: row.device_ip }], edges: [] } }));
    }
    if (p.endsWith('/timeline')) return r.fulfill(json({ found: true, count: 0, events: [] }));
    if (p.endsWith('/processes')) return r.fulfill(json({ found: true, process_count: 0, roots: [] }));
    if (p === '/api/reports') return r.fulfill(json({ count: 0, reports: [] }));
    return r.fulfill(json({}, 404));
  });

  t.at = 'scanner incident';
  await go('/investigate/queue', 2500);
  const panel = page.locator('section.inv-plan[data-proposal]');
  ok(await seen(page.locator('.proposal-what', { hasText: `Hold internet traffic of ${SCAN}` }), 8000), 'a confirmed scan proposes holding the source address');
  ok(await vis(page.locator('.inv-plan-step', { hasText: 'scan.confirmed.ip (rules 2)' })), 'the rule and rule-table version are shown');
  ok(/^[0-9a-f]{32}$/.test(await panel.first().getAttribute('data-proposal')), 'the panel carries the proposal id');
  const ttls = await page.locator('.proposal-approve label').allInnerTexts();
  ok(ttls.map((s) => s.trim()).join('|') === '1 h|15 min|1 min', `TTL choices are the rule's and shorter only (${ttls.join(', ')})`);

  t.at = 'approve 1 min';
  await page.locator('.proposal-approve label', { hasText: '1 min' }).locator('input').check();
  await page.click('.proposal-approve-btn');
  await t.approve({});
  await page.waitForTimeout(600);
  const a = posted[0] || {};
  ok(posted.length === 1 && a.kind === 'hold_ip' && a.target === SCAN && a.ttl === '60' && a.seq === '7' && a.csrf === 'c'.repeat(32),
    `Approve sends one guarded hold_ip for ${SCAN}, 60 s (${JSON.stringify(a)})`);
  ok(/^hqprop1 [0-9a-f]{12} r2 scan\.confirmed\.ip$/.test(a.reason || ''), `the audit reason is the provenance (${a.reason})`);
  ok(await seen(page.locator('.proposal-active', { hasText: `hold ip ${SCAN}` }), 4000), 'the panel then shows the active hold, not Approve');
  ok(!(await vis(page.locator('.proposal-approve-btn'))), 'no second Approve while it runs');

  t.at = 'observe-only incident';
  await page.locator('text=Known C2 port 4444').first().click();
  await page.waitForTimeout(1500);
  ok(await vis(page.locator('.hp-live-state', { hasText: 'No automated plan proposed yet' })), 'a signature-only incident proposes nothing');
}
