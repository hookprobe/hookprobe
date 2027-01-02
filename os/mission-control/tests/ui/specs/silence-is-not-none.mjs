// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "None" and "0" are the device's to say. Before it has sent a list, no page says that the list is empty; once it has, the page
// says so by itself. And what could not be read or done is said in words: no address of the API, and no words of the browser.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const EMPTY = {
    '/api/devices': { count: 0, devices: [] }, '/api/flows': { count: 0, flows: [] }, '/api/detections': { count: 0, detections: [] }, '/api/incidents': { count: 0, incidents: [] }, '/api/engines': { engines: [] },
    '/api/actions': { active: [], audit: [] }, '/api/enforcement': { policy: 'observe by default', sources: [], count: 0 }, '/api/owner-rules': { persistent: true, journal: { records: 0 }, rules: [], refused: [] }, '/api/lan-access': { exceptions: [], blocked: [] },
    '/api/network': { available: false }, '/api/upload': { store: true, chunk_max: 16384, recent: [], in_flight: null, types: [], activations: [] }, '/api/qsecbit': { history: [] }, '/api/config': { state: 'none', generation: 0, floor: 0 },
    '/api/wifi/calibration': { state: 'idle', last: null },
  };
  const st = { lists: 503, session: 200 };
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids', 'wan', 'wifi'] }));
    if (p === '/api/session') return r.fulfill(st.session === 200 ? json({ csrf: 'c', next_seq: 1, max_ttl_s: 3600 }) : json({ error: 'sign in' }, st.session));
    if (p === '/api/stream') return r.fulfill({ status: 200, contentType: 'text/event-stream', body: 'retry: 500\n\nevent: update\ndata: {"detections":[{"id":"det:x","ts":1}],"incidents":[],"qsecbit":[]}\n\n' });
    return r.fulfill(st.lists !== 200 ? json({ error: 'not now' }, st.lists) : EMPTY[p] ? json(EMPTY[p]) : json({}, 404));
  });
  const main = async () => (await page.locator('main').innerText()).replace(/\s+/g, ' ');

  // What each page says with empty lists, and must not say without an answer.
  const PAGES = [
    ['/', 'Home', /No devices have joined yet|\b0 online/, /No devices have joined yet/],
    ['/mission', 'Mission Control', /No detections yet|No protective actions recorded|Nothing has happened yet|not the gateway|not running|\b0 (devices|protective)/, /No detections yet.*No protective actions recorded.*not the gateway.*0 devices.*not running.*Nothing has happened yet/],
    ['/detect/feed', 'Detect', /(All|Critical|High|Medium|Low) · 0/, /All · 0/],
    ['/observe/live', 'Observe', /Nothing matches|(Connections|Detections|Devices) 0/, /Nothing matches/],
    ['/observe/events', 'Timeline', /Nothing to show yet/, /Nothing to show yet/],
    ['/automate/playbooks', 'Automate', /0 (incidents|in force|open)/, /0 incidents.*0 in force.*0 open/],
    ['/protect/firewall', 'Protect', /No owner rules/, /No owner rules/],
    ['/network/wan', 'Get Online', /No Wi-Fi network/, /No Wi-Fi network/],
    ['/admin/config', 'Settings', /Nothing recorded yet|Automatic rollback off/, /Nothing recorded yet/],
  ];
  for (const [url, name, none] of PAGES) {
    await go(url, 1200);
    const text = await main();
    ok(!none.test(text) && /Checking…|Loading…|—/.test(text), `${name}: without an answer the page does not say "none" (${text.match(none)?.[0] ?? 'nothing of the kind'})`);
  }
  await go('/protect/firewall', 800);
  await page.click('[role=tab]:has-text("Enforcement")');
  ok(!/None now|No temporary actions|· 0/.test(await main()), 'Protect: nor that nothing is held or isolated');

  // The device answers while the page is open.
  const comes = async (none, ms) => { for (const end = Date.now() + ms; Date.now() < end; await page.waitForTimeout(250)) if (none.test(await main())) return true; return false; };
  for (const i of [0, 1]) {
    st.lists = 503; await go(PAGES[i][0], 800); st.lists = 200;
    ok(await comes(PAGES[i][3], 14000), `${PAGES[i][1]}: once the device has answered, the page says "none" without a reload`);
  }
  for (const [url, name, , none] of PAGES.slice(2)) { await go(url, 300); ok(await comes(none, 4000), `${name}: a device with empty lists still has its sentence`); }

  // A list that could not be read, in words.
  for (const [status, words] of [[401, 'Your sign-in has ended. Sign in again.'], [503, 'HTTP 503']]) {
    st.lists = status;
    for (const url of ['/investigate/queue', '/detect/feed']) {
      await go(url, 900);
      ok(await vis(page.locator(`main >> text=${words}`).first()) && !/\/api\/|->/.test(await main()), `${url}: ${status} is said as "${words}"`);
    }
  }

  // A button, after the sign-in has ended.
  st.lists = 200; await go('/admin/config', 900); st.session = 401;
  await page.locator('main button:has-text("Restart")').first().click(); await t.approve({ reason: 'a test', key: 'label' });
  ok(await seen(page.locator('text=Your sign-in has ended, so nothing was done. Sign in again.').first(), 4000) && !/\/api\/|->/.test(await main()), 'restart: says that the sign-in has ended, and that nothing was done');
}
