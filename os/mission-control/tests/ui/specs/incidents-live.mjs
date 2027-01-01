// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Incidents while a page is open. heqk's update always says `"incidents":[]`, which means "read them again"; an
// acknowledged source is not an open question; and silence from the device is never shown as good news.
const A = '198.51.100.1', B = '198.51.100.2';
const T0 = Math.floor(Date.now() / 1000) - 600;
const inc = (ip, over = {}) => ({ id: `inc:heqk:${ip}`, ts: T0, title: `Port scan from ${ip}`, device_ip: ip, priority: 'High', status: 'open', threat_score: 0.6, ...over });

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const st = { incidents: null, session: 200, slow: {}, acks: [], active: [], events: 0 };
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  await page.route('**/api/**', async (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids', 'wan'] }));
    if (p === '/api/session') return r.fulfill(st.session === 200 ? json({ csrf: 'c', next_seq: 1, max_ttl_s: 3600 }) : json({ error: 'sign in' }, st.session));
    // One update a connection: the browser comes back after `retry` for the next one, as after a dropped stream.
    if (p === '/api/stream') { st.events++; return r.fulfill({ status: 200, contentType: 'text/event-stream', body: 'retry: 500\n\nevent: update\ndata: {"detections":[],"incidents":[],"qsecbit":[]}\n\n' }); }
    if (p === '/api/incidents') return r.fulfill(st.incidents ? json({ count: st.incidents.length, incidents: st.incidents }) : json({}, 503));
    if (p === '/api/qsecbit') return r.fulfill(json({ history: [] }));
    if (p === '/api/actions' && m === 'POST') {
      const f = new URLSearchParams(r.request().postData());
      if (f.get('kind') === 'ack') { st.acks.push(f.get('target')); st.incidents = st.incidents.map((i) => (i.device_ip === f.get('target') ? { ...i, status: 'acknowledged' } : i)); st.active = [{ id: 1, kind: 'ack', target: f.get('target'), expires_in_s: null }]; }
      return r.fulfill(json({ ok: true, id: 1 }));
    }
    if (p === '/api/actions') return r.fulfill(json({ active: st.active, audit: [] }));
    if (p === '/api/reports') return r.fulfill(json({ count: 0, reports: [] }));
    const d = p.match(/^\/api\/incidents\/([^/]+)(\/\w+)?$/);
    if (d) {
      const i = (st.incidents ?? []).find((x) => x.id === decodeURIComponent(d[1]));
      if (!i) return r.fulfill(json({}, 404));
      await new Promise((f) => setTimeout(f, st.slow[i.device_ip] ?? 0));
      if (d[2] === '/timeline') return r.fulfill(json({ incident: i.id, events: [{ ts: i.ts, id: 'det:1', kind: 'detection', label: `seen from ${i.device_ip}` }] }));
      if (d[2]) return r.fulfill(json({ incident: i.id, found: true, process_count: 0, roots: [] }));
      return r.fulfill(json({ ...i, explanation: { why: `Why ${i.device_ip}`, confidence: 0.9, evidence: 2, model: null, related_events: [] }, attack_path: { incident: i.id, node_count: 0, edge_count: 0, nodes: [], edges: [] } }));
    }
    return r.fulfill(json({}, 404));
  });
  const bell = () => page.locator('.notif-btn').getAttribute('aria-label');

  // The device answers, but its incident list does not come.
  await go('/', 1500);
  ok(!(await vis(page.locator('text=Nothing needs you right now'))) && !(await vis(page.locator('text=Everything detected is in the timeline'))), 'Home: no good news while the incidents could not be read');
  ok(await vis(page.locator('text=The device did not send its incidents')), 'Home: says that the device did not send them');
  st.incidents = [];
  ok(await seen(page.locator('text=Nothing needs you right now'), 9000), 'Home: reads them again by itself, and then says that nothing needs you');

  // A new incident, with the page left open.
  st.incidents = [inc(A)];
  ok(await seen(page.locator('text=1 incident needs your review'), 9000), 'Home: a new incident appears while the page is open');
  ok(/1 open/.test(await bell()), 'the bell counts it');

  // Acknowledge it.
  await go('/investigate/queue', 1800);
  await page.click('button:text-is("Acknowledge")'); await t.approve({ reason: 'known scanner' });
  await page.waitForTimeout(700);
  ok(st.acks[0] === A && await vis(page.locator('.inv-status', { hasText: 'acknowledged' })) && await page.locator('button:text-is("Acknowledge")').isDisabled(), 'Investigate: after the acknowledgement the page shows it, without a reload');
  ok(/0 open/.test(await bell()), 'the bell no longer counts it');
  await go('/', 1500);
  ok(await vis(page.locator('text=Nothing needs you right now')) && !(await vis(page.locator('text=protective action'))), 'Home: nothing to look at, and an acknowledgement is no protective action');
  st.incidents = [inc(A, { status: 'acknowledged', ts: T0 + 7200 })];
  ok(await seen(page.locator('text=1 incident needs your review'), 9000), 'Home: the same source still active two hours later asks again');

  // Two incidents, the first one slow to answer.
  st.incidents = [inc(A), inc(B, { ts: T0 - 60 })]; st.slow = { [A]: 1500 };
  await go('/investigate/queue', 900);
  await page.locator('.inv-q-title', { hasText: B }).click();
  await page.waitForTimeout(2200);
  ok(await vis(page.locator('.inv-title', { hasText: B })) && !(await vis(page.locator('.inv-title', { hasText: A }))), 'Investigate: the late answer for the first incident does not replace the second');
  ok(await vis(page.locator('text=seen from ' + B)) && !(await vis(page.locator('text=seen from ' + A))), 'Investigate: nor does its late timeline');

  // The sign-in has ended.
  st.session = 401;
  await page.click('button:has-text("Hold source 1 h")');
  ok(await seen(page.locator('.approve-sheet', { hasText: 'Traffic between two devices in your network goes on.' }), 5000), 'Hold source: the question says what a hold does not stop');
  await t.approve({ reason: 'scan' });
  ok(await seen(page.locator('text=Your sign-in has ended, so nothing was done'), 3000), 'Hold source: an ended sign-in is said, not swallowed');
  st.session = 200; st.slow = {};

  // Nothing there at all.
  st.incidents = [];
  await go('/investigate/queue', 1500);
  ok(await vis(page.locator('text=Nothing to investigate')) && !(await vis(page.locator('text=Loading incident story'))), 'Investigate: an empty queue is said, not loaded for ever');
  ok(await vis(page.locator('.inv-graph-input')) && await vis(page.locator('text=No node explored yet')), 'Investigate: the evidence graph is there without an incident');
}
