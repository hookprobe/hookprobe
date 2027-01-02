// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Administration → Accounts: only on a device that answers /api/accounts/database; setting the database, what is refused before and
// after it is sent, following the connection, changing it, and removing it.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const NONE = { set: false, address: null, name: null, user: null, authority_sha256: null, state: 'none', why: null, since_ms: null, program: true };
  const CERT = `-----BEGIN CERTIFICATE-----\n${'QUJD'.repeat(200)}\n-----END CERTIFICATE-----`;
  let view = null, sent = [], refuse = null;
  await page.route('**/api/**', (r) => {
    const q = r.request(), p = new URL(q.url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'c', next_seq: 4 }));
    if (!view || p !== '/api/accounts/database') return r.fulfill(json({}, 404));
    if (q.method() === 'GET') return r.fulfill(json(view));
    const f = Object.fromEntries(new URLSearchParams(q.postData() ?? '')); sent.push({ ...f, mark: q.headers()['x-hq-csrf'] });
    if (f.owner_key !== 'right') return r.fulfill(json({ ok: false, refused: 're-authentication failed' }, 403));
    if (refuse) return r.fulfill(json({ ok: false, refused: refuse }, 400));
    view = f.op === 'remove' ? NONE : { ...NONE, set: true, address: f.address, name: f.name, user: f.user, authority_sha256: 'ab'.repeat(32), state: 'opening' };
    return r.fulfill(json({ ok: true }));
  });
  const nav = page.locator('[aria-label="Settings"] >> text="Accounts"'), now = page.locator('[aria-label="Database of accounts now"]'), form = page.locator('form[aria-label="Set the database"]');
  const button = (name) => page.locator(`.pcard button:text-is("${name}")`).first();
  const input = (label) => form.locator(`label:has-text("${label}")`).locator('input, textarea');
  const show = async () => { await go('/admin/identity', 900); await nav.click(); };
  const words = async () => (await now.innerText()).replace(/\s+/g, ' ');

  await go('/admin/identity', 900);
  ok(!(await vis(nav)), 'a device without accounts shows nothing of it');
  view = { ...NONE, program: false }; await show();
  ok(/nobody can sign in with an account yet/.test(await words()) && /program that makes the connection is not installed/.test(await words()), 'nothing set: nobody can sign in with an account, and the missing program is named');
  ok(!(await vis(button('Remove'))), 'there is nothing to remove');

  view = NONE; await button('Set the database').click();
  const full = { 'Address and port': '10.0.0.5:3306', 'Name in the database': 'Accounts server', User: 'connector', Password: 'a long password', 'Certificate of': CERT };
  for (const [label, v] of Object.entries(full)) { ok(await button('Connect').isDisabled(), `without "${label}" nothing can be sent`); await input(label).fill(v); }
  ok(await button('Connect').isEnabled() && await input('Password').getAttribute('type') === 'password', 'with every field it can, and the password is not shown while it is typed');
  for (const [label, bad, say] of [['Address and port', 'db.example:3306', 'A name does not work here'], ['Certificate of', `${CERT}\n-----BEGIN ${'PRIVATE'} KEY-----`, 'This is a private key']]) {
    await input(label).fill(bad);
    ok(await vis(form.locator(`text=${say}`)) && await button('Connect').isDisabled(), `"${say}" is said at the field, and nothing is sent`);
    await input(label).fill(full[label]);
  }
  ok(sent.length === 0, 'nothing has left the page yet');

  await button('Connect').click(); await t.approve({ key: 'wrong' });
  ok(await seen(now.locator('text=The device did not accept the password'), 5000) && await input('Password').inputValue() === full.Password, 'a wrong device password is said in words, and the form stays filled in');
  refuse = 'the certificate has ended'; await button('Connect').click(); await t.approve({ key: 'right' });
  ok(await seen(now.locator('text=The device refused it: the certificate has ended'), 5000), 'a refusal of the device is shown');
  refuse = null; await button('Connect').click(); await t.approve({ key: 'right' });
  ok(await seen(now.locator('text=Connecting…'), 5000) && !(await vis(form)), 'accepted: the page says that it connects, and the form is gone');
  const s = sent.at(-1);
  ok(s.op === 'set' && s.address === '10.0.0.5:3306' && s.name === 'Accounts server' && s.user === 'connector' && s.password === full.Password && s.authority === CERT && s.mark === 'c', 'the device gets every field, with the mark of the page');
  ok(/set, and never shown/.test(await words()) && !(await page.content()).includes(full.Password), 'the password is nowhere on the page any more');

  view = { ...view, state: 'waiting', why: 'the time is not known yet' };
  ok(await seen(now.locator('text=Not connected: the time is not known yet.'), 5000) && /nobody can be added or removed/.test(await words()), 'why it waits, and what does not work until then');
  view = { ...view, state: 'ready', why: '' };
  ok(await seen(now.locator('text="Connected."'), 5000), 'the page follows the connection by itself');
  await t.shot('ready', true);

  await button('Change').click();
  ok(await input('Address and port').inputValue() === '10.0.0.5:3306' && await input('Password').inputValue() === '' && await input('Certificate of').inputValue() === '' && await button('Connect').isDisabled(), 'to change it, the password and the certificate have to be typed again');
  await t.shot('change', true);
  await button('Cancel').click();
  ok(/everybody who is signed in with an account is signed out/.test(await words()), 'before "Remove" the page says what it does');
  await button('Remove').click();
  ok(await seen(page.locator('.approve-sheet >> text=The accounts stay in the database.'), 3000), 'and asks once more');
  await t.approve({ key: 'right' });
  ok(await seen(now.locator('text=None is set'), 5000) && sent.at(-1).op === 'remove' && !('password' in sent.at(-1)), 'removed');

  await page.setViewportSize({ width: 390, height: 844 }); await button('Set the database').click();
  ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone nothing sticks out');
  await t.shot('phone', true);
}
