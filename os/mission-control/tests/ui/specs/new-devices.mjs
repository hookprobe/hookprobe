// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// D-01: My Network changes what happens to a device that has never been here (heqk `/api/new-devices`). The device's dry
// run makes the plan; Approve sends the ticked devices, a reason, permanent=true and the device password in one request;
// "verified" appears only once the device reports the setting and a rule for each approved device.
export default async function (t) {
  const { page, ok, go, vis } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const MAC = (k) => `02:00:00:00:00:0${k}`;
  const st = { setting: 'full', rules: [], posts: [], fail: false, asker: true };
  const known = (f) => {
    const approve = (f.approve ?? '').split(' ');
    return [1, 2, 3].map((k) => {
      const own = st.rules.includes(MAC(k)), held = k === 3;
      return { mac: MAC(k), ip: `10.66.0.${k}`, active: k !== 2, private_mac: k === 2, policy: own ? 'full' : st.setting, policy_basis: own ? 'owner_rule' : st.setting === 'full' ? 'default' : 'new_device',
        isolated: held, state: held ? 'held' : own ? 'listed' : 'new', approve: approve.includes(MAC(k).replace(/:/g, '')), asker: st.asker && k === 1 };
    });
  };
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/devices') return r.fulfill(json({ count: 3, devices: [1, 2, 3].map((k) => ({ id: `d${k}`, ip: `10.66.0.${k}`, mac: MAC(k), first_seen: 1, last_seen: 2, policy: 'full', label: ['Laptop', 'Phone', 'Camera'][k - 1] })) }));
    if (p === '/api/owner-rules') return r.fulfill(json({ persistent: true, journal: { records: 1, damaged: false, full: false }, rules: st.rules.map((target, i) => ({ seq: i + 1, kind: 'device_policy', target, value: 'full', effective: true, shadowed_by: null })), refused: [] }));
    if (p === '/api/new-devices' && m === 'GET') return st.fail ? r.fulfill(json({}, 500)) : r.fulfill(json({ setting: st.setting, journal_damaged: false, journal_rollback: false, devices_file_refused: false, warning: null, waiting: [], more: false }));
    if (p === '/api/new-devices') {
      const f = Object.fromEntries(new URLSearchParams(r.request().postData() ?? ''));
      st.posts.push(f);
      const macs = (f.approve ?? '').split(' ').filter(Boolean);
      const lockout = f.value !== 'full' && (!st.asker || !macs.includes('020000000001') && !st.rules.includes(MAC(1)));
      const a = { ok: true, dry_run: f.dry_run === '1', seq: 0, before: st.setting, after: f.value, approvals: macs.length, asker: st.asker ? { path: 'device', mac: MAC(1) } : { path: 'unknown', mac: null } };
      if (f.dry_run === '1') return r.fulfill(json({ ...a, would_refuse: lockout ? 'lockout: approve the device you are using, or use the management path (the asking device must be known by its lease)' : null, devices: known(f), count: 3 }));
      st.rules.push(...macs.map((x) => x.match(/../g).join(':'))); st.setting = f.value;
      return r.fulfill(json({ ...a, seq: 7 }));
    }
    return r.fulfill(json({}, 404));
  });

  await go('/network/zones', 1500);
  const card = page.locator('section[aria-label="New devices"]');
  ok(await vis(card.locator('text=A new device gets full access.')), 'the card says what a new device gets, also when that is full access');
  await card.locator('button:has-text("Change this")').click();
  ok(await card.locator('input[type=radio][value=full]').isChecked() && st.posts.length === 0, 'the setting in force is chosen, and nothing is asked yet');

  await card.locator('input[type=radio][value=internet_only]').check(); await page.waitForTimeout(500);
  ok(st.posts.length === 1 && st.posts[0].dry_run === '1' && !st.posts[0].approve && !st.posts[0].owner_key, 'a choice asks the device with a dry run, without the password');
  const boxes = card.locator('input[type=checkbox]');
  ok(await boxes.count() === 2 && await boxes.nth(0).isChecked() && await boxes.nth(1).isChecked(), 'from full access: the known devices are ticked, and an isolated one is not offered');
  ok(await boxes.nth(0).isDisabled() && await vis(card.locator('text=the device that you are using')), 'the device in use cannot be unticked');
  ok(await vis(card.locator('text=cannot be approved here')), 'an isolated device is named as one that has to be moved');
  // one read that fails does not throw the half-made change away
  st.fail = true; await page.waitForTimeout(11_000);
  ok(await boxes.count() === 2, 'a failed read of the setting keeps the choice open'); st.fail = false;
  await boxes.nth(1).uncheck();
  await card.locator('button:has-text("Show what would change")').click(); await page.waitForTimeout(500);
  const lines = await card.locator('.plan-diff-line').allTextContents();
  ok(lines.some((l) => /New devices: full access → internet only/.test(l)) && lines.some((l) => /Approved, with full access: Laptop \(10\.66\.0\.1\)/.test(l)) && lines.some((l) => /Phone \(10\.66\.0\.2\): full access → internet only/.test(l)) && lines.some((l) => /Camera \(10\.66\.0\.3\): isolated now/.test(l)), 'the plan names each device and what it gets');
  ok(st.posts.length === 2 && st.setting === 'full', 'nothing is written before Approve');

  await card.locator('.plan-diff >> text=Reject').click(); await page.waitForTimeout(200);
  ok(await boxes.count() === 2 && !(await boxes.nth(1).isChecked()), 'Reject goes back to the list, with the ticks as they were');
  await card.locator('button:has-text("Show what would change")').click(); await page.waitForTimeout(500);
  await card.locator('.plan-diff button:has-text("Approve")').click();
  await page.locator('.approve-sheet').waitFor({ state: 'visible' });
  await t.approve({ reason: 'guests often', key: 'label-password-0001' }); await page.waitForTimeout(1500);
  const sent = st.posts.at(-1);
  ok(sent.value === 'internet_only' && sent.approve === '020000000001' && sent.permanent === 'true' && sent.owner_key === 'label-password-0001' && sent.reason === 'guests often' && !sent.dry_run, 'Approve sends the ticked devices, the reason, permanent=true and the password in one request');
  ok(/New devices now get internet only\./.test(await card.locator('.plan-diff-status').textContent() ?? ''), 'verified from the read-back');
  await card.locator('button:has-text("Close")').click(); await page.waitForTimeout(300);
  ok(await vis(card.locator('text=A new device gets internet access only')), 'the card says the new setting');

  // back to full access: no list, the plan at once, and no approvals in the request
  await card.locator('button:has-text("Change this")').click();
  await card.locator('input[type=radio][value=full]').check(); await page.waitForTimeout(500);
  ok((await card.locator('.plan-diff-line').allTextContents()).some((l) => /Phone \(10\.66\.0\.2\): internet only → full access/.test(l)) && !st.posts.at(-1).approve, 'back to full access: the plan says who gets in');
  await card.locator('button:has-text("Close")').click();

  // the device cannot tell who is asking: Approve is not offered, and the page says why
  st.asker = false; st.setting = 'full'; st.rules = [];
  await go('/network/zones', 1500);
  await card.locator('button:has-text("Change this")').click();
  await card.locator('input[type=radio][value=quarantine]').check(); await page.waitForTimeout(500);
  await card.locator('button:has-text("Show what would change")').click(); await page.waitForTimeout(500);
  ok(await vis(card.locator('text=it would lock you out')) && await card.locator('.plan-diff-actions[aria-hidden="true"]').count() === 1, 'a change that the device would refuse cannot be approved, with the reason');

  // on a phone: targets of 44 px and no sideways scrolling
  await page.setViewportSize({ width: 390, height: 844 });
  const small = await card.locator('button, label').evaluateAll((l) => l.filter((e) => e.getBoundingClientRect().height > 0 && e.getBoundingClientRect().height < 43.5).map((e) => e.textContent.trim().slice(0, 20)));
  ok(small.length === 0 && await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `on a phone: 44 px targets, nothing to scroll sideways${small.length ? ` (small: ${small.join(', ')})` : ''}`);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.unroute('**/api/**');
}
