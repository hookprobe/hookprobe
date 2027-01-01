// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A plan on My Network stays until its owner is done with it. The page reads the device list every ten seconds, and once more
// when a change is in force. Neither may ask for the plan again: that took "Applied and verified" off the page and offered
// "Approve plan" a second time, and it lost the outcome when it happened while the password was typed.
export default async function (t) {
  const { page, ok, go, seen, vis } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000), MAC = '02:00:00:00:00:07';
  const st = { policy: 'full', previews: 0, lists: 0 };
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/devices') { st.lists++; return r.fulfill(json({ count: 1, devices: [{ id: 'd1', ip: '10.66.0.7', mac: MAC, first_seen: now - 90, last_seen: now, policy: st.policy, label: 'Camera' }] })); }
    if (p === '/api/owner-rules' && m === 'POST') {
      const f = Object.fromEntries(new URLSearchParams(r.request().postData() ?? '')), before = st.policy;
      if (f.dry_run === '1') { st.previews++; return r.fulfill(json({ ok: true, seq: 0, dry_run: true, before, after: f.value, shadowed_by: null, asker: { path: 'management', mac: null } })); }
      st.policy = f.value;
      return r.fulfill(json({ ok: true, seq: 4, dry_run: false, before, after: f.value, shadowed_by: null }));
    }
    if (p === '/api/owner-rules') return r.fulfill(json({ persistent: true, journal: { records: 1, damaged: false, full: false }, rules: st.policy === 'full' ? [] : [{ seq: 4, kind: 'device_policy', target: MAC, value: st.policy, effective: true, shadowed_by: null }], refused: [] }));
    return r.fulfill(json({}, 404));
  });
  const drawer = page.locator('.drawer'), chip = (name) => drawer.locator(`.l0-chip:has-text("${name}")`);
  const reread = async () => { const n = st.lists; for (let i = 0; i < 60 && st.lists === n; i++) await page.waitForTimeout(250); await page.waitForTimeout(500); return st.lists > n; };

  await go('/network/zones', 1200);
  await page.click('.dev-btn >> text=Camera'); await chip('Internet only').click();
  ok(await seen(drawer.locator('button:has-text("Approve plan")'), 3000) && st.previews === 1, 'one change, one preview');
  await drawer.locator('button:has-text("Approve plan")').click();
  const sheet = page.locator('.approve-sheet');
  ok(await seen(sheet, 3000) && await reread() && st.previews === 1 && await vis(sheet), 'the list is read again while the password is asked: the plan stays');
  await t.approve({ reason: 'needs only the internet', key: 'sample-password' });
  ok(await seen(drawer.locator('.plan-diff-status:has-text("Applied and verified.")'), 4000), 'the outcome is said');
  await page.waitForTimeout(1200);
  ok(await vis(drawer.locator('.plan-diff-status:has-text("Applied and verified.")')) && st.previews === 1, 'and it stays when the list shows the new zone');
  ok(/Zone\s*Internet only/.test(await drawer.textContent()) && await drawer.locator('button:has-text("Approve plan")').count() === 0, 'the same change is not offered again');
  await chip('Quarantine').click();
  ok(await seen(drawer.locator('.plan-diff-line:has-text("internet_only → quarantine")'), 3000) && st.previews === 2, 'another zone is another plan, and that one is asked for');
}
