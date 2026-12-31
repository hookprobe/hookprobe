// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Who signed in" (SignIns.tsx, ADR 0089 Amendment A5), against a simulated device.
//  - preview and a device without `graph_access`: no card, no link, no request;
//  - sessions with places and actions; one used from two places says so; refused sign-ins;
//  - from an incident to the sign-ins of its device: the scan and the sign-in in one answer;
//  - unknown device, no answer: said so, nothing invented; a host name never becomes markup.
const T0 = 1767000000;
const place = (address, device, local = true) => ({ address, device, local, first: T0, last: T0 + 600 });
const sess = (session, o = {}) => ({ session, user: 'owner', at: T0, clock: true, ended: false, from: [place('192.168.1.20', 'Kitchen tablet')], did: [], ...o });
const INC = 'inc:heqk:10.0.0.7';

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const card = page.locator('[data-sign-ins]');
  let asked = [];
  const device = async (grant, answer, path = '/admin/identity/#identity') => {
    asked = [];
    await page.unroute('**/api/**').catch(() => {});
    await page.route('**/api/**', (r) => {
      const u = new URL(r.request().url());
      if (u.pathname === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
      if (u.pathname === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], ...(grant ? { graph_access: true } : {}), denied: {} }));
      if (u.pathname === '/api/graph/access') { asked.push(u.search); return r.fulfill(answer ? json(answer) : json({ error: 'x' }, u.search ? 404 : 500)); }
      if (u.pathname === `/api/incidents/${encodeURIComponent(INC)}`) {
        return r.fulfill(json({ id: INC, ts: T0, title: 'Port scan from 10.0.0.7', device_ip: '10.0.0.7', priority: 'medium', status: 'open', threat_score: 0.4,
          explanation: { why: 'Many ports tried.', confidence: 0.8, evidence: 1, model: null, related_events: ['det:heqk:5'] },
          attack_path: { incident: INC, node_count: 0, edge_count: 0, nodes: [], edges: [] } }));
      }
      return r.fulfill(json({}, 404));
    });
    await page.goto('about:blank');
    await go(path, 1500);
  };
  const full = { sessions: [
    sess('1a2b3c4d', { did: [{ action: 'isolate', target: '192.168.1.31', result: 'done', count: 1, last: T0 + 500 }, { action: 'rule', target: null, result: 'refused', count: 2, last: T0 + 400 }] }),
    sess('00000002', { ended: true, from: [place('192.168.1.21', null), place('198.51.100.7', null, false)] }),
  ], refused: [{ address: '192.168.1.44', device: null, count: 12, first: T0, last: T0 + 9, clock: true }], complete: true };

  await go('/admin/identity/#identity', 1500);
  ok(!(await vis(card)), 'preview: no card');
  await device(false, full);
  ok(await seen(page.locator('text=Change device password').first(), 5000) && !(await vis(card)) && asked.length === 0, 'a device that does not state graph_access: no card, nothing asked');

  await device(true, full);
  const a = card.locator('[data-session="1a2b3c4d"]'), b = card.locator('[data-session="00000002"]');
  ok(await seen(a, 5000) && asked.join() === '', 'the latest sessions are asked for once');
  ok(await vis(a.locator('[data-row]', { hasText: 'From Kitchen tablet (192.168.1.20)' })) && await vis(a.locator('[data-row]', { hasText: 'Isolated 192.168.1.31' })), 'from where, and what was done');
  ok(await vis(a.locator('[data-row]', { hasText: 'Refused: changed a rule, 2 times' })), 'an action that the device refused is listed as refused');
  ok(await vis(b.locator('[data-moved]', { hasText: 'Used from 2 places.' })) && (await a.locator('[data-moved]').count()) === 0, 'a session used from two places says so, the other does not');
  ok(await vis(b.locator('[data-row]', { hasText: '198.51.100.7, outside this network' })), 'an outside address is said to be outside');
  ok(await vis(card.locator('[data-refused]', { hasText: '12 refused sign-ins from 192.168.1.44' })), 'refused sign-ins, with their number');
  const fits = await card.locator('p').evaluateAll((els) => els.every((e) => e.scrollWidth <= e.clientWidth + 1));
  ok(fits, 'no line is cut off');

  await device(true, full, `/investigate/incident/?id=${encodeURIComponent(INC)}`);
  const link = page.locator('[data-sign-ins-link]');
  ok(await seen(link, 5000) && asked.length === 0, 'an incident links to the sign-ins of its device and asks nothing itself');
  await device(true, { ...full, detections: ['det:heqk:5'] }, await link.getAttribute('href'));
  ok(await seen(card.locator('[data-both]', { hasText: 'One detection names this device too.' }), 5000) && asked.join() === '?device=10.0.0.7', 'the detection and the sign-ins of one device in one answer');

  await device(true, null, '/admin/identity/?device=10.0.0.9#identity');
  ok(await seen(card.locator('text=No device with this address is known here now.'), 5000), 'an unknown device is said to be unknown');
  await device(true, null);
  ok(await seen(card.locator('text=The device did not answer.'), 5000) && (await card.locator('[data-session]').count()) === 0, 'no answer: said so, nothing invented');

  await device(true, { sessions: [sess('0000000a', { clock: false, from: [place('192.168.1.9', '<img src=x onerror=alert(1)>')] })], refused: [], complete: false });
  ok(await seen(card.locator('[data-session="0000000a"]', { hasText: 'time not known' }), 5000) && (await card.locator('img').count()) === 0, 'without a clock no time is shown, and a host name never becomes markup');
  ok(await vis(card.locator('text=Some sign-ins or actions may be missing from this list.')), 'an incomplete answer says so');
  await device(true, { sessions: Array.from({ length: 14 }, (_, i) => sess((i + 16).toString(16).padStart(8, '0'))), refused: [], complete: true });
  ok(await seen(card.locator('text=Show all 14'), 5000) && (await card.locator('[data-session]').count()) === 10, 'ten sessions first');
  await card.locator('text=Show all 14').click();
  ok((await card.locator('[data-session]').count()) === 14, 'then all of them');
}
