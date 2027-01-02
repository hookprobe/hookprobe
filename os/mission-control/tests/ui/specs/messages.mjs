// Administration → Messages: only on a device that answers /api/messages; the first key, opening, reading as text only, answered, deleted,
// another device password, beginning anew. The words at the end are the device's own.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const OTHER = 'the messages are closed with another owner key: type the former one too, or begin anew without them';
  const T = 1_798_800_000;
  const BAD = '<img src=x onerror="window.broken=1">';
  const text = { a1: { name: 'Zoë Ångström', email: 'zoe@example.org', topic: 'Partner', text: `Hello\n${BAD}` }, a2: { name: 'B', email: 'b@example.org', topic: 'Other', text: 'second' } };
  const id = (n) => `00000000000000${n}`;
  let view = null, key = 'right', former = null, asked = [];
  const row = (n, came, answered = null) => ({ id: id(n), came, answered });
  await page.route('**/api/**', async (r) => {
    const u = new URL(r.request().url()), q = r.request(), f = new URLSearchParams(q.postData() ?? '');
    if (u.pathname === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (u.pathname === '/api/session') return r.fulfill(json({ csrf: 'c', next_seq: 4 }));
    if (!view || !u.pathname.startsWith('/api/messages')) return r.fulfill(json({}, 404));
    const no = (refused, s) => r.fulfill(json({ ok: false, refused }, s));
    if (q.method() === 'POST' && q.headers()['x-hq-csrf'] !== 'c') return no('csrf', 403);
    switch (u.pathname) {
      case '/api/messages': return r.fulfill(json(u.searchParams.get('before') ? { ...view, list: [row('a0', null, 0)], more: false } : view));
      case '/api/messages/open':
        asked.push(Object.fromEntries(f));
        if (f.get('owner_key') !== key) return no('re-authentication failed', 403);
        if (f.get('anew') === '1') { view = { ...view, key: 'ready', open: true, list: [], taken: 0, more: false }; former = null; return r.fulfill(json({ ok: true, done: 1 })); }
        if (former && !f.get('former_key')) return no(OTHER, 409);
        if (former && f.get('former_key') !== former) return no('this is not the former owner key', 400);
        former = null;
        view = { ...view, key: 'ready', open: true };
        return r.fulfill(json({ ok: true, done: 1 }));
      case '/api/messages/close': view = { ...view, open: false }; return r.fulfill(json({ ok: true, done: 1 }));
      case '/api/messages/one': {
        if (!view.open) return no('the messages are not open: type the owner key', 403);
        return r.fulfill(json({ ok: true, ...text[u.searchParams.get('id').slice(-2)] }));
      }
      case '/api/messages/answered': view = { ...view, list: view.list.map((x) => (x.id === f.get('id') ? { ...x, answered: T } : x)) }; return r.fulfill(json({ ok: true, done: 1 }));
      case '/api/messages/delete': view = { ...view, taken: view.taken - 1, list: view.list.filter((x) => x.id !== f.get('id')) }; return r.fulfill(json({ ok: true, done: 1 }));
      default: return r.fulfill(json({}, 404));
    }
  });
  const nav = page.locator('[aria-label="Settings"] >> text=Messages');
  const button = (name) => page.locator(`button:text-is("${name}")`).first();
  const all = page.locator('[aria-label="All messages"]'), one = page.locator('[aria-label="One message"]');
  const show = async () => { await go('/admin/identity', 1200); await nav.click(); };
  await go('/admin/identity', 1200);
  ok(!(await vis(nav)), 'a device without such a form shows nothing of it');

  view = { key: 'none', open: false, loading: false, why: null, taken: 0, room: 4852, clock: false, list: [], more: false };
  await show();
  ok(await seen(page.locator('text=Visitors cannot write to you yet.'), 5000), 'without a key: nobody can write, and the page says so');
  await button('Take messages').click(); await t.approve({ key: 'wrong' });
  ok(await seen(page.locator('text=The device did not accept the password, so nothing changed.'), 5000), 'a wrong password: said in words');
  await button('Take messages').click(); await t.approve({ key });
  ok(await seen(page.locator('text=Visitors can write to you now.'), 5000), 'the first key');

  view = { ...view, open: false, clock: true, taken: 4000, list: [row('a2', T + 60), row('a1', T)], more: true };
  await show();
  ok(await seen(all, 5000) && !(await vis(button('Read'))) && await vis(page.locator('text=Not answered').first()), 'closed: the list has times, and nothing can be read');
  ok(await vis(page.locator('text=There is little room left.')), 'from 80 % on: a warning');
  await button('Open messages').click(); await t.approve({ key });
  await button('Read').waitFor({ timeout: 5000 });
  await all.locator('button:text-is("Read")').nth(1).click();
  await one.waitFor({ timeout: 5000 });
  const said = await one.innerText();
  ok(said.includes('Zoë Ångström') && said.includes(BAD) && !(await page.evaluate(() => window.broken)) && (await one.locator('img').count()) === 0, 'what a stranger wrote is shown as text and nothing else');
  await button('Show older ones').click();
  ok(await seen(page.locator('text=before the clock was set').first(), 5000) && !(await vis(button('Show older ones'))), 'older ones, also one without a time');
  await all.locator('button:text-is("Answered")').nth(1).click();
  ok(await seen(page.locator('text=Marked as answered. It is deleted after 90 days.'), 5000) && await vis(page.locator('text=Answered on').first()), 'answered');
  await all.locator('button:text-is("Delete")').nth(1).click(); await t.approve({});
  ok(await seen(page.locator('text=Deleted.'), 5000) && view.list.length === 1 && !(await vis(one)), 'deleted, and it is no longer on the screen');
  await button('Close').click();
  ok(await seen(page.locator('text=Closed. Only the device password opens them'), 5000) && !(await vis(button('Read'))), 'closed by hand');

  former = 'the one before';
  await button('Open messages').click(); await t.approve({ key });
  ok(await seen(page.locator('text=The messages are still closed with the former device password.'), 5000), 'another device password: the page says what is needed');
  asked = [];
  await button('Use the former password').click(); await t.approve({ key: 'the one before' });
  ok(await seen(page.locator('text=From now on the password you have now opens them.'), 5000) && asked[0].owner_key === key && asked[0].former_key === 'the one before', 'both passwords are sent, and the messages are open');
  asked = [];
  await button('Begin again with a new key').click(); await t.approve({ key });
  ok(await seen(page.locator('text=There is a new key.'), 5000) && asked[0].anew === '1' && !(await vis(all)), 'a new key: what was there is gone');

  view = { ...view, key: 'damaged', open: false };
  await show();
  ok(await seen(page.locator('text=The key of the messages is damaged'), 5000) && !(await vis(button('Open messages'))) && await vis(button('Begin again with a new key')), 'a damaged key: only beginning again is offered');
  view = { key: 'off', open: false, loading: false, why: 'this machine has no place for messages', taken: 0, room: 0, clock: false, list: [], more: false };
  await show();
  ok(await seen(page.locator('text=No messages on this machine: this machine has no place for messages.'), 5000), 'a machine without a place says why');
}
