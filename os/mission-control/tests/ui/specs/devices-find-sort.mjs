// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// My Network, the list: one field finds a device, and the headings sort.
//  - the text is looked for in the name, the address, the hardware address, the maker and the kind, without regard to capitals;
//  - until a heading is pressed the order is the device's own; a second press turns it around; `aria-sort` stands on one heading only;
//  - addresses are sorted as numbers; the field and the order work together; the other views have no field;
//  - nothing left is said; finding and sorting ask the device nothing.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000);
  let asked = 0;
  const dev = (n, ip, mac, ago, more) => ({ id: `d${n}`, ip, mac, first_seen: now - 9000, last_seen: now - ago, source: 'dhcp', policy: 'full', active: true, ...more });
  const list = [
    dev(1, '10.66.0.10', '02:00:00:00:00:0a', 7200, { label: 'Zeta lamp', vendor: 'Lumen Works' }),
    dev(2, '10.66.0.9', '02:00:00:00:00:cc', 30, { label: 'alpha TV', policy: 'internet_only' }),
    dev(3, '10.66.0.100', '02:00:00:00:00:0b', 86400 * 2, { label: 'Mid cam', category: 'camera', policy: 'quarantine', active: false })];
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/devices') { asked++; return r.fulfill(json({ count: 3, devices: list })); }
    return r.fulfill(json({}, 404));
  });
  await go('/network/devices', 800);
  const table = page.locator('table.l0-table').filter({ hasText: 'Last seen' }), rows = table.locator('tbody tr');
  const field = page.locator('main input[type=search], main input[type=text]');
  ok(await seen(rows.filter({ hasText: 'Mid cam' }), 8000) && await field.count() === 1, 'the list has three devices and one field');
  ok(await field.evaluate((e) => [...(e.labels ?? [])].some((l) => l.innerText.trim().length > 2)), 'the field has a label that can be read');
  const ips = async () => { await page.waitForTimeout(150); return (await rows.locator('td:nth-child(3)').allTextContents()).map((x) => x.trim().split('.').pop()).join(); };
  const head = (name) => table.locator('thead th').filter({ has: page.locator(`button:has-text("${name}")`) });
  const press = async (name) => { await head(name).locator('button').click(); return ips(); };
  const sorted = async () => (await table.locator('thead th').evaluateAll((l) => l.map((e) => e.getAttribute('aria-sort')))).filter((x) => x && x !== 'none');
  ok(await ips() === '10,9,100' && (await sorted()).length === 0, 'at first: the order of the device, and no heading sorts');
  const before = asked;
  for (const [name, up] of [['Device', '9,100,10'], ['Address', '9,10,100'], ['Last seen', '100,10,9']]) {
    const down = up.split(',').reverse().join(), one = await press(name), a = await sorted(), two = await press(name), b = await sorted();
    ok([up, down].includes(one) && two === one.split(',').reverse().join(), `${name}: sorts, and a second press turns it around (${one} / ${two})`);
    ok(a.length === 1 && b.length === 1 && a[0] === (one === up ? 'ascending' : 'descending') && b[0] !== a[0] && !!(await head(name).getAttribute('aria-sort')), `${name}: aria-sort says which way, on this heading only`);
  }
  for (const name of ['Zone', 'Status']) { const one = await press(name), two = await press(name); ok(one !== two && (await sorted()).length === 1, `${name}: sorts, and turns around (${one} / ${two})`); }
  const find = async (text) => { await field.fill(text); return ips(); };
  ok(await find('ALPHA') === '9', 'by the name, in capitals too');
  ok(await find('66.0.100') === '100', 'by the address');
  ok(await find('00:CC') === '9', 'by the hardware address');
  ok(await find('lumen') === '10', 'by the maker');
  ok(await find('camera') === '100', 'by the kind');
  await press('Address');
  await find(''); const all = await ips();
  ok(await find('l') === all.split(',').filter((x) => x !== '100').join(), 'the field and the order work together');
  ok(await find('nothing-like-this') === '' && await vis(page.locator('text=No device matches.')), 'nothing left: said');
  ok(asked === before, 'finding and sorting ask the device nothing');
  await find(''); await rows.filter({ hasText: 'alpha TV' }).locator('.dev-btn').click();
  ok(await seen(page.locator('.drawer', { hasText: 'alpha TV' }), 3000), 'a device still opens from its row');
  await page.keyboard.press('Escape');
  await page.setViewportSize({ width: 390, height: 844 }); await page.waitForTimeout(200);
  ok(await vis(field) && await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'on a phone: the field is there, and the page does not scroll sideways');
  await page.setViewportSize({ width: 1440, height: 900 });
  await go('/network/zones', 800);
  ok(await seen(page.locator('.dev-btn', { hasText: 'alpha TV' }), 5000) && await field.count() === 0, 'the zones have no such field');
  await page.unroute('**/api/**');
}
