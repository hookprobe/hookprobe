// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Was this right?" on the incident view (OwnerLabel.tsx, ADR 0089 D6), and "Your answers" under Detect, Rules (OwnerAnswers.tsx).
//  - preview and a device without `graph_labels`: no control at all;
//  - a device that grants it: two taps store a label, with the fields the route defines and the token;
//  - a stored label in the incident's answer is shown, and can be changed;
//  - a refusal is shown in the device's words and nothing is claimed as stored;
//  - a label off the device's lists is not shown.
import yourAnswersLive from './live/your-answers.mjs';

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
  await yourAnswers(t);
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

// "Your answers": counted for each rule, and a file without an address.
async function yourAnswers(t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const label = (verdict, reason) => ({ label: { verdict, reason, at: 1795000300, clock: true } });
  const det = (n, rule_id, msg, extra = {}) => ({ id: `det:heqk:${n}`, ts: 1795000000 + n, rule_id, rule_msg: `${msg} (PASS, suspicious)`, category: 'scan', severity: 3, mitre: '', src_ip: '10.0.0.7', dst_ip: '203.0.113.9', dst_port: 8443, confidence: 0.8, ...extra });
  const dets = [det(9, 1200113, 'Port scan', label('right', 'real_attack')), det(8, 1200150, 'Slow address sweep', label('wrong', 'own_device')),
    det(7, 1200150, 'Slow address sweep', label('wrong', 'expected_service')), det(6, 1200150, 'Slow address sweep', label('unsure', 'other')), det(5, 1200117, 'Lateral movement')];
  const incs = [{ id: ID, ts: 1795000009, title: 'Port scan from 198.51.100.1 (3 detections)', device_ip: '198.51.100.1', priority: 'Medium', status: 'open', threat_score: 0.6, ...label('right', 'test_traffic') }];
  let asked = [];
  const device = async (grant, detections, incidents, status = 200, kept = null, keptStatus = 404) => {
    asked = [];
    await page.unroute('**/api/**').catch(() => {});
    await page.route('**/api/**', (r) => {
      const u = new URL(r.request().url()), p = u.pathname;
      if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
      if (p === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], ...(grant ? { graph_labels: true } : {}), denied: {} }));
      if (u.search === '?limit=500') asked.push(p);
      if (p === '/api/graph/answers') return r.fulfill(kept ? json(kept) : json({}, keptStatus));
      if (p === '/api/detections') return r.fulfill(json({ count: detections.length, detections }));
      if (p === '/api/incidents') return r.fulfill(u.search === '?limit=500' && status !== 200 ? json({}, status) : json({ count: incidents.length, incidents }));
      return r.fulfill(json({}, 404));
    });
    await go('/detect/feed', 1500);
    await page.locator('[role=tab]', { hasText: 'Rules' }).click();
  };
  const card = page.locator('[data-owner-answers]');
  const show = card.locator('button', { hasText: 'Show your answers' });

  await device(false, dets, incs);
  ok(await seen(page.locator('section[aria-label="Engines"]'), 5000) && !(await vis(card)), 'Your answers: not there without graph_labels');

  await device(true, dets, incs);
  ok(await seen(show, 5000) && asked.length === 0 && !(await vis(card.locator('button', { hasText: 'Save as a file' }))), 'Your answers: nothing is read before the button is pressed');
  await show.click();
  ok(await seen(card.locator('tbody tr').first(), 5000) && asked.sort().join() === '/api/detections,/api/incidents', 'Your answers: one reading of both lists');
  const rows = await card.locator('tbody tr').evaluateAll((l) => l.map((r) => [...r.cells].map((c) => c.textContent).join('|')));
  ok(rows.join('#') === 'Slow address sweep · 1200150|0|2|1#Port scan · 1200113|1|0|0', `Your answers: counted for each rule, false alarms first, unanswered rules left out (${rows.join('#')})`);
  ok(await vis(card.locator('text=One more answer is about an incident. It is in the file.')), 'Your answers: an incident is not counted for a rule');
  const [file] = await Promise.all([page.waitForEvent('download'), card.locator('button', { hasText: 'Save as a file' }).click()]);
  const chunks = []; for await (const c of await file.createReadStream()) chunks.push(c);
  const text = Buffer.concat(chunks).toString('utf8');
  ok(/^hookprobe-answers-\d{4}-\d\d-\d\d\.csv$/.test(file.suggestedFilename()) && text.trim().split('\n').length === 6, 'Your answers: the file has a line for each answer');
  ok(!/10\.0\.0\.7|203\.0\.113|198\.51\.100/.test(text) && text.includes('incident,,Port scan,'), 'Your answers: the file holds no address, also not from the title of an incident');
  ok(await vis(card.locator('text=Nothing was sent anywhere.')), 'Your answers: said after saving');

  await device(true, [det(5, 1200117, 'Lateral movement')], []);
  await show.click();
  ok(await seen(card.locator('text=No answer about a detection or an incident that the device still lists.'), 5000) && !(await vis(card.locator('button', { hasText: 'Save as a file' }))), 'Your answers: none, and no empty file');

  await device(true, dets, incs, 503);
  await show.click();
  ok(await seen(card.locator('text=The device did not answer.'), 5000) && !(await vis(card.locator('table'))), 'Your answers: one list missing, so no half count');

  // a device with GET /api/graph/answers, as heqk writes it: rules without the 1,200,000, and the listed answers once more
  const row = (rule, seen, verdict, reason, at = 1795000300) => ({ about: 'detection', rule, seen, verdict, reason, at, clock: true });
  const kept = { kept: 'the newest 64 across restarts', answers: [row(113, 1795000009, 'right', 'real_attack'), row(150, 1795000008, 'wrong', 'own_device'),
    { about: 'incident', rule: null, seen: null, verdict: 'right', reason: 'test_traffic', at: 1795000300, clock: true }, row(150, 1794000000, 'wrong', 'test_traffic', 1794000500), row(160, 1793000000, 'right', 'other', 1793000500)] };
  const table = () => card.locator('tbody tr').evaluateAll((l) => l.map((r) => [...r.cells].map((c) => c.textContent).join('|')).join('#'));
  await device(true, dets, incs, 200, kept);
  await show.click();
  ok(await seen(card.locator('tbody tr').first(), 5000) && await table() === 'Slow address sweep · 1200150|0|3|1#Port scan · 1200113|1|0|0#Rule · 1200160|1|0|0', `Your answers: older ones count too, and the listed ones only once (${await table()})`);
  ok(await vis(card.locator('text=your newest 64 answers')) && await vis(card.locator('text=One more answer is about an incident.')), 'Your answers: says what is counted');

  // the same with the detection's number in each row (kernel, #3521), and read by the check that runs against a real device
  const ids = ['det:heqk:9', 'det:heqk:8', null, null, null];
  await device(true, dets, incs, 200, { ...kept, answers: [...kept.answers.map((a, n) => ({ ...a, id: ids[n] })), { ...row(150, 1795000008, 'wrong', 'own_device'), id: null }] });
  await show.click();
  ok(await seen(card.locator('tbody tr').first(), 5000) && await table() === 'Slow address sweep · 1200150|0|4|1#Port scan · 1200113|1|0|0#Rule · 1200160|1|0|0', `Your answers: by its number, an answer that only looks like a listed one counts too (${await table()})`);
  await yourAnswersLive(t);
  await device(true, [], [], 200, { ...kept, answers: [{ ...row(115, 1793000000, 'wrong', 'own_device'), id: null, what: 'Resource-exhaustion shed', severity: 3 }] });
  await show.click();
  ok(await seen(card.locator('tbody tr').first(), 5000) && await table() === 'Resource-exhaustion shed · 1200115|0|1|0', `Your answers: an older one has the name of its rule, with no detection listed (${await table()})`);

  await device(true, dets, incs, 200, null, 503);
  await show.click();
  ok(await seen(card.locator('text=The device did not answer.'), 5000) && !(await vis(card.locator('table'))), 'Your answers: the older ones did not come, so no short count');
}
