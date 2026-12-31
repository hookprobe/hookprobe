// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Erase its network history" in a device's drawer (ForgetDevice.tsx, ADR 0089 A6.4).
//  - preview, a device without `graph_forget`, and a row without a hardware address: no control;
//  - two taps, the hardware address and the token are sent, once; what is not erased is said before;
//  - only the device's own yes is called "Erased"; a refusal, a 404, no answer and an ended sign-in are said as they are;
//  - the answer for one device is never shown on another.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const box = page.locator('[data-forget-device]');
  const now = Math.floor(Date.now() / 1000);
  const dev = (id, mac, hostname) => ({ id, ip: `10.99.0.${id}`, mac, hostname, first_seen: now - 900, last_seen: now, active: true });
  let posts = [], hold = null;
  const device = async (grant, reply, session = json({ csrf: 'tok-7', next_seq: 4 })) => {
    posts = [];
    await page.unroute('**/api/**').catch(() => {});
    await page.route('**/api/**', async (r) => {
      const p = new URL(r.request().url()).pathname;
      if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
      if (p === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], ...(grant ? { graph_forget: true } : {}), denied: {} }));
      if (p === '/api/devices') return r.fulfill(json({ count: 3, devices: [dev(7, '02:00:00:00:00:07', 'printer'), dev(8, '02:00:00:00:00:08', '<img src=x>'), dev(9, null, 'nomac')] }));
      if (p === '/api/session') return r.fulfill(session);
      if (p === '/api/graph/forget') {
        posts.push({ method: r.request().method(), body: Object.fromEntries(new URLSearchParams(r.request().postData() || '')), csrf: r.request().headers()['x-hq-csrf'] });
        if (hold) await hold;
        return reply === 'none' ? r.abort() : r.fulfill(reply);
      }
      return r.fulfill(json({}, 404));
    });
    await go('/network/devices', 1200);
  };
  const open = async (name) => {
    if (await vis(page.locator('[role="dialog"]'))) { await page.keyboard.press('Escape'); await page.waitForTimeout(300); }
    await page.locator('.dev-btn', { hasText: name }).first().click();
    await seen(page.locator('text=Hardware address').first(), 5000);
  };
  const press = async () => { await box.locator('button', { hasText: 'Erase its network history' }).click(); await box.locator('button', { hasText: 'Erase for good' }).click(); };
  const says = (text) => seen(box.locator('[role="status"]', { hasText: text }), 5000);

  await device(false, json({ ok: true }));
  await open('printer');
  ok(!(await vis(box)), 'a device without the route: no control');

  await device(true, json({ ok: true }));
  await open('nomac');
  ok(!(await vis(box)), 'no hardware address on record: no control');
  await open('printer');
  ok(await seen(box, 5000) && (await box.locator('button').count()) === 1, 'granted: one button');
  await box.locator('button').click();
  ok(await vis(box.locator('text=It does not erase detections, your answers to them, sign-ins or the DNS log.')) && posts.length === 0, 'what stays is said first, and nothing is sent yet');
  await box.locator('button', { hasText: 'Cancel' }).click();
  ok((await box.locator('button').count()) === 1 && posts.length === 0, 'cancel sends nothing');
  await press();
  ok(await says('Erased. If the device is still on the network'), 'the device said yes');
  ok(posts.length === 1 && posts[0].method === 'POST' && posts[0].body.mac === '02:00:00:00:00:07' && posts[0].csrf === 'tok-7', `one request with the hardware address and the token (${JSON.stringify(posts)})`);

  for (const [reply, want, why] of [
    [json({ ok: false, refused: 'unknown device' }, 404), 'Nothing to erase: no network history is held for this device.', 'a device the graph does not know'],
    [json({ ok: false, refused: 'the graph server is not available' }, 503), 'Not erased: the graph server is not available.', 'the graph is down'],
    [json({}), 'Not erased: the device gave no reason.', 'an answer without a yes is no yes'],
    ['none', 'may or may not have erased', 'no answer'],
  ]) {
    await device(true, reply);
    await open('printer'); await press();
    ok(await says(want) && !(await vis(box.locator('text=Erased.'))), `${why}: said as it is`);
  }
  await device(true, json({ ok: true }), json({}, 401));
  await open('printer'); await press();
  ok(await says('Your sign-in has ended, so nothing was done.') && posts.length === 0, 'an ended sign-in: said, and nothing sent');

  // the answer comes when another device is open already
  let let_go; hold = new Promise((r) => { let_go = r; });
  await device(true, json({ ok: true }));
  await open('printer'); await press();
  ok(await seen(box.locator('button[disabled]', { hasText: 'Erasing…' }), 3000), 'while it runs the button cannot be pressed again');
  await open('<img');
  let_go(); hold = null; await page.waitForTimeout(500);
  ok((await box.locator('[role="status"]').count()) === 0 && (await box.locator('button', { hasText: 'Erase its network history' }).count()) === 1, 'the answer for one device is not shown on another');
  await box.locator('button').click();
  ok(await vis(box.locator('text=<img src=x>')) && (await box.locator('img').count()) === 0, "a device's name never becomes markup");
}
