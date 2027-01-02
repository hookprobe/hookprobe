// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "What your server tried to connect to" (Outgoing.tsx, ADR 0089 Amendment A8), against a simulated server.
//  - preview and a device without `graph_outgoing`: no card, no request;
//  - only allowed places; a place that nothing had allowed comes first; who set the alert hook;
//  - an answer that is not complete never says that all is well; no answer: said so.
const T0 = 1767000000;
const rec = (o) => ({ address: '198.51.100.1', protocol: 'udp', port: 123, purpose: 'time', expected: true, count: 24, first: T0, last: T0 + 600, clock: true, session: null, source: null, ...o });
const HOOK = rec({ address: '203.0.113.7', protocol: 'tcp', port: 443, purpose: 'alert', session: '1a2b3c4d', source: '192.0.2.9' });
const odd = (i) => rec({ address: `203.0.113.${i}`, protocol: 'tcp', port: 4444, purpose: null, expected: false, count: 1 });

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const card = page.locator('[data-outgoing]');
  const says = (text) => seen(card.locator('[data-summary]', { hasText: text }), 5000);
  let asked = 0;
  const server = async (grant, answer) => {
    asked = 0;
    await page.unroute('**/api/**').catch(() => {});
    await page.route('**/api/**', (r) => {
      const u = new URL(r.request().url());
      if (u.pathname === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
      if (u.pathname === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], ...(grant ? { graph_outgoing: true, graph_access: true } : {}), denied: {} }));
      if (u.pathname === '/api/graph/outgoing') { asked += 1; return r.fulfill(answer ? json({ since: T0, clock: true, complete: true, ...answer }) : json({}, 500)); }
      return r.fulfill(json({}, 404));
    });
    await page.goto('about:blank');
    await go('/observe/live/', 1500);
  };

  await go('/observe/live/', 1500);
  ok(!(await vis(card)), 'preview: no card');
  await server(false, { records: [odd(66)] });
  ok(await seen(page.locator('h1', { hasText: 'Observe' }), 5000) && !(await vis(card)) && asked === 0, 'a device that does not state graph_outgoing: no card, nothing asked');

  await server(true, { records: [rec(), HOOK] });
  ok(await says('Only places that are allowed.') && asked === 1, 'only allowed places, asked once');
  ok(await vis(card.locator('[data-expected]', { hasText: 'Your alert hook: 203.0.113.7, port 443, 24 times · Set in session 1a2b3c4d, signed in from 192.0.2.9' })), 'the alert hook names the session that set it');
  ok(await vis(card.locator('[data-since]')) && await vis(card.locator('a', { hasText: 'Who signed in' })), 'since when it is watched, and the way to the sign-ins');

  await server(true, { records: [odd(66), rec(), HOOK] });
  ok(await says('One place that nothing on this server had allowed.') && await vis(card.locator('[data-odd]', { hasText: 'Tried 203.0.113.66, port 4444, once' })), 'a place that nothing had allowed');
  const order = await card.locator('[data-odd], [data-expected]').evaluateAll((e) => e.map((x) => x.hasAttribute('data-odd')));
  ok(order.join() === 'true,false,false' && await vis(card.locator('text=Nothing was blocked.')), 'it comes first, and the page says that nothing was blocked');

  await server(true, { records: [rec()], complete: false });
  ok(await says('This list is not complete') && (await card.locator('text=Only places that are allowed').count()) === 0, 'an incomplete answer never says that all is well');
  await server(true, null);
  ok(await seen(card.locator('text=The server did not answer.'), 5000) && (await card.locator('[data-summary]').count()) === 0, 'no answer: said so, nothing invented');

  await server(true, { records: Array.from({ length: 64 }, (_, i) => odd(i + 1)), complete: false });
  ok(await says('64 places') && (await card.locator('[data-odd]').count()) === 10, 'ten places first');
  await card.locator('text=Show all 64').click();
  ok((await card.locator('[data-odd]').count()) === 64, 'then all of them');
  await page.setViewportSize({ width: 360, height: 740 });
  ok(await card.locator('p').evaluateAll((els) => els.every((e) => e.scrollWidth <= e.clientWidth + 1)), 'no line is cut off on a phone');
  await page.setViewportSize({ width: 1440, height: 900 });
}
