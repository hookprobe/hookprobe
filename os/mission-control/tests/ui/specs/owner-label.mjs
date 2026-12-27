// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Was this right?" on the incident view (OwnerLabel.tsx, ADR 0089 D6).
//  - preview and a device without `graph_labels`: no control at all;
//  - a device that grants it: two taps store a label, with the fields the route defines and the token;
//  - a stored label in the incident's answer is shown, and can be changed;
//  - a refusal is shown in the device's words and nothing is claimed as stored;
//  - a label off the device's lists is not shown.
const ID = 'inc:heqk:198.51.100.1';

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const card = page.locator('[data-owner-label]');
  let posts = [];
  const device = async (caps, label, answer = { ok: true, kept: 'until restart' }, status = 200) => {
    posts = [];
    await page.unroute('**/api/**').catch(() => {});
    await page.route('**/api/**', (r) => {
      const p = new URL(r.request().url()).pathname;
      // as heqk answers: /api/health lists the manifest's grants; /api/capabilities adds `"graph_labels":true` in a build with the route
      if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: caps.filter((c) => c !== 'graph_labels') }));
      if (p === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: caps.filter((c) => c !== 'graph_labels'), ...(caps.includes('graph_labels') ? { graph_labels: true } : {}), denied: {} }));
      if (p === '/api/session') return r.fulfill(json({ csrf: 'tok-7', next_seq: 4 }));
      if (p === '/api/graph/label' && r.request().method() === 'POST') {
        posts.push({ body: Object.fromEntries(new URLSearchParams(r.request().postData() || '')), csrf: r.request().headers()['x-hq-csrf'] });
        return r.fulfill(json(answer, status));
      }
      if (p === `/api/incidents/${encodeURIComponent(ID)}`) {
        return r.fulfill(json({ id: ID, ts: 1795000000, title: 'Port scan from 198.51.100.1', device_ip: '198.51.100.1', priority: 'medium', status: 'open', threat_score: 0.4,
          explanation: { why: 'Port scan seen from this address.', confidence: 0.8, evidence: 1, model: null, related_events: [] },
          attack_path: { incident: ID, node_count: 0, edge_count: 0, nodes: [], edges: [] }, ...(label ? { label } : {}) }));
      }
      return r.fulfill(json({}, 404));
    });
    await go(`/investigate/incident/?id=${encodeURIComponent(ID)}`, 1800);
  };

  await go('/investigate/incident/', 1800);
  ok(!(await vis(card)), 'preview: no control (no device to store anything)');

  await device(['ids', 'wan'], null);
  ok(await seen(page.locator('text=Port scan from 198.51.100.1').first(), 5000) && !(await vis(card)), 'a device without graph_labels: no control');

  await device(['ids', 'wan', 'graph_labels'], null);
  ok(await seen(card, 5000) && (await card.locator('button').count()) === 3, 'granted: the question with three answers');
  ok(!(await vis(card.locator('input, textarea'))), 'nothing can be typed');
  await card.locator('button', { hasText: 'No, a false alarm' }).click();
  ok(await vis(card.locator('button', { hasText: 'It is my own device' })) && !(await vis(card.locator('button', { hasText: 'A real attack' }))) && posts.length === 0, 'a false alarm: its reasons, "a real attack" not among them, nothing sent yet');
  await card.locator('button', { hasText: 'It is my own device' }).click();
  ok(await seen(card.locator('text=You marked this as a false alarm: it is my own device.'), 5000), 'stored: said back in one line');
  ok(posts.length === 1 && posts[0].body.target === ID && posts[0].body.verdict === 'wrong' && posts[0].body.reason === 'own_device' && posts[0].csrf === 'tok-7', 'one write: target, verdict, reason, with the session token');
  ok(await vis(card.locator('text=Stored on this device until it restarts.')), 'how long it is kept, in the device’s own term');

  await device(['graph_labels'], { verdict: 'right', reason: 'real_attack', at: 1795000300 });
  ok(await seen(card.locator('text=You marked this as right: a real attack.'), 5000) && posts.length === 0, 'a label the device holds is shown, nothing sent');
  await card.locator('button', { hasText: 'Change' }).click();
  await card.locator('button', { hasText: 'Not sure' }).click();
  ok(await seen(card.locator('text=You marked this: not sure.'), 5000) && posts.length === 1 && posts[0].body.verdict === 'unsure' && posts[0].body.reason === 'other', 'changed in one tap: not sure needs no reason');

  await device(['graph_labels'], { verdict: 'wrong', reason: 'test_traffic', at: 2280, clock: false });
  ok(await seen(card.locator('text=Marked (the device had no clock)'), 5000), 'a label stored without a clock: no time of day is invented');

  await device(['graph_labels'], null, { ok: false, refused: 'unknown target' }, 404);
  await card.locator('button', { hasText: 'Yes, it was right' }).click();
  await card.locator('button', { hasText: 'A real attack' }).click();
  ok(await seen(card.locator('text=Not stored: unknown target'), 5000) && !(await vis(card.locator('text=You marked this'))), 'refused: the device’s reason, nothing claimed as stored');

  await device(['graph_labels'], { verdict: 'wrong', reason: '<img src=x onerror=alert(1)>', at: 1 });
  ok(await seen(card.locator('button', { hasText: 'Not sure' }), 5000) && !(await vis(card.locator('text=You marked this'))) && (await card.locator('img').count()) === 0, 'a label off the lists is not shown and never becomes markup');

  await detectRows(t);
}

// The same control on a detection's card in the Detect feed, compact: one button until it is pressed.
async function detectRows(t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const det = (n, extra = {}) => ({ id: `det:heqk:${n}`, ts: 1795000000 + n, rule_id: 150, rule_msg: `Slow address sweep ${n}`, category: 'scan', severity: 3, mitre: '', src_ip: '10.0.0.7', dst_ip: '203.0.113.9', dst_port: 8443, confidence: 0.8, ...extra });
  let posts = [];
  const device = async (grant) => {
    posts = [];
    await page.unroute('**/api/**').catch(() => {});
    await page.route('**/api/**', (r) => {
      const p = new URL(r.request().url()).pathname;
      if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
      if (p === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], ...(grant ? { graph_labels: true } : {}), denied: {} }));
      if (p === '/api/session') return r.fulfill(json({ csrf: 'tok-9', next_seq: 2 }));
      if (p === '/api/detections') return r.fulfill(json({ count: 2, detections: [det(256, { label: { verdict: 'wrong', reason: 'own_device', at: 1795000300, clock: true } }), det(255)] }));
      if (p === '/api/graph/label' && r.request().method() === 'POST') { posts.push(Object.fromEntries(new URLSearchParams(r.request().postData() || ''))); return r.fulfill(json({ ok: true, kept: 'until restart' })); }
      return r.fulfill(json({}, 404));
    });
    await go('/detect/feed', 1800);
  };
  const row = (n) => page.locator('article', { hasText: `Slow address sweep ${n}` });

  await device(false);
  ok(await seen(row(255), 5000) && (await page.locator('[data-owner-label]').count()) === 0, 'Detect, no grant: the cards carry no control');

  await device(true);
  ok(await seen(row(256).locator('text=You marked this as a false alarm: it is my own device.'), 5000), 'Detect: a detection the owner already judged says so on its card');
  const c = row(255).locator('[data-owner-label]');
  ok(await vis(c.locator('button', { hasText: 'Was this right?' })) && (await c.locator('button').count()) === 1, 'Detect: an unjudged detection shows one small button, not three');
  await c.locator('button', { hasText: 'Was this right?' }).click();
  await c.locator('button', { hasText: 'Yes, it was right' }).click();
  await c.locator('button', { hasText: 'A real attack' }).click();
  ok(await seen(c.locator('text=You marked this as right: a real attack.'), 5000) && posts.length === 1 && posts[0].target === 'det:heqk:255' && posts[0].verdict === 'right' && posts[0].reason === 'real_attack', 'Detect: three taps store it for that detection');
}
