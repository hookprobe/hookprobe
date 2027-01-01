// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// What a person must know BEFORE the approval, and that no tooltip carries alone:
//  - a zone without a way to Mission Control warns whoever moves the device in use, and nobody else; the other zones do not;
//  - "Isolate 1 h" says what it stops, on the sheet where the password is asked;
//  - a Shield rule for a name that Shield decides before it reads the owner's rules is said to change nothing.
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..', '..');

export default async function (t) {
  const { page, ok, go, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000);
  // How Shield answers a name today (`before` of the dry run); any other name: "allowed".
  const NOW = { 'dns.google': 'doh-blocked', 'pool.ntp.org': 'floor', 'mask.icloud.com': 'relay-seen' };
  let policy = 'full', shadow = null, asker, newer = false, kept = []; // `asker` undefined, `newer` false: a kernel from before 2027-01-01
  const sent = [];
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/devices') return r.fulfill(json({ count: 1, devices: [{ id: 'd1', ip: '10.66.0.7', mac: '02:00:00:00:00:07', first_seen: now - 90, last_seen: now, policy, label: 'Laptop' }] }));
    if (p === '/api/owner-rules' && m === 'POST') {
      const f = Object.fromEntries(new URLSearchParams(r.request().postData() ?? ''));
      sent.push(f);
      const [before, after] = f.kind === 'device_policy' ? [policy, f.value] : [NOW[f.target] ?? 'allowed', f.kind === 'shield_allow' ? 'allow-rule' : 'blocked'];
      const first = newer && f.kind !== 'device_policy' && !!NOW[f.target]; // Shield decides the name first: nothing changes, and why
      return r.fulfill(json({ ok: true, seq: 0, dry_run: true, before, after: first ? before : after, shadowed_by: f.kind === 'device_policy' ? shadow : first ? "Shield decides this name before the owner's rules" : null, asker }));
    }
    if (p === '/api/owner-rules') return r.fulfill(json({ persistent: true, journal: { records: 1, damaged: false, full: false }, rules: kept, refused: [] }));
    return r.fulfill(json({}, 404));
  });

  // The kernel still says what the warnings rest on.
  const kernel = (f) => readFileSync(join(ROOT, 'os/kernel/kernel/src', f), 'utf8');
  ok(/\(Pol::InternetOnly, Dest::Internet\) \| \(Pol::LanOnly, Dest::Lan \| Dest::DeviceMgmt\)/.test(kernel('devpolicy.rs')), 'kernel: only full access and "Local only" reach Mission Control');
  const shield = kernel('shield.rs'), at = shield.indexOf('\nfn classify('), rules = shield.indexOf('allow_table()', at);
  ok(at > 0 && ['FLOOR', 'RELAY', 'DOH', 'Verdict::Ddr', 'Verdict::Canary'].every((k) => { const i = shield.indexOf(k, at); return i > 0 && i < rules; }), 'kernel: Shield decides these names before it reads the rules');
  ok(['floor', 'doh-blocked', 'relay-blocked', 'doh-seen', 'relay-seen', 'ddr', 'canary'].every((k) => shield.includes(`"${k}"`)), 'kernel: and calls them as the page does');

  // My Network: moving a device.
  const drawer = page.locator('.drawer');
  const move = async (label) => {
    await go('/network/zones', 1200);
    await page.click('.dev-btn >> text=Laptop'); await page.waitForTimeout(200);
    await drawer.locator(`.l0-chip:has-text("${label}")`).click();
    await seen(drawer.locator('text=Zone'), 3000); await page.waitForTimeout(500);
    return drawer.locator('.plan-diff-warn').allTextContents();
  };
  const lost = (w) => w.some((x) => /you lose Mission Control on it, and you need another device/.test(x));
  ok(lost(await move('Internet only')) && sent.length === 1 && sent[0].dry_run === '1', 'Internet only: the loss of Mission Control is said with the preview');
  ok(lost(await move('Quarantine')), 'Quarantine: the same');
  ok(!lost(await move('Local only')) && sent.at(-1).value === 'lan_only', 'Local only keeps Mission Control: no warning');
  shadow = 'signed DEVICES.TXT line (pinned)';
  const pinned = await move('Quarantine');
  ok(!lost(pinned) && pinned.some((x) => /not take effect: the signed device list \(DEVICES\.TXT\) fixes this device\./.test(x)), 'a rule that would not take effect: only that is said');
  shadow = null;
  // The device says who asks.
  asker = { path: 'device', mac: '02:00:00:00:00:07' };
  const own = await move('Quarantine');
  ok(lost(own) && own.some((x) => /You are using this device now\./.test(x)) && !own.some((x) => /Is this the device/.test(x)), 'the device in use: said as a fact, not asked');
  asker = { path: 'device', mac: '02:00:00:00:00:08' };
  ok((await move('Quarantine')).length === 0, 'another device of the home: no warning');
  asker = { path: 'management', mac: null };
  ok((await move('Internet only')).length === 0, 'from the management network: no warning');
  asker = { path: 'unknown', mac: null };
  ok((await move('Quarantine')).some((x) => /Is this the device that you are using now\?/.test(x)), 'the device cannot tell who asks: the question stays');
  const api = kernel('ownerapi.rs');
  ok(['device', 'management', 'unknown'].every((k) => api.includes(`{\\"path\\":\\"${k}\\",\\"mac\\":`)) && api.includes('",\\"asker\\":"'), 'kernel: says who asks in these three words');

  // Isolate: the sheet with the password says what stops.
  await go('/network/zones', 1200);
  await page.click('.dev-btn >> text=Laptop'); await page.waitForTimeout(200);
  await drawer.locator('button:has-text("Isolate 1 h")').click();
  const body = page.locator('#approve-body');
  ok(await seen(body, 3000) && /stops the internet for this device, and its traffic to your other devices/.test(await body.textContent()) && /you lose Mission Control on it until then/.test(await body.textContent()), 'Isolate: what it stops is on the sheet, not only in a tooltip');
  await page.keyboard.press('Escape');

  // Protect: a new Shield rule.
  const rule = async (kind, name) => {
    await go('/protect/firewall', 1000);
    await page.click('button:has-text("+ Rule")');
    await drawer.locator(`.l0-chip:has-text("${kind}")`).click();
    await drawer.locator('input').fill(name);
    await drawer.locator('button:has-text("Preview the change")').click(); await page.waitForTimeout(600);
    return { warn: (await drawer.locator('.plan-diff-warn').allTextContents()).join(' '), text: await drawer.textContent() };
  };
  let x = await rule('Always allow', 'dns.google');
  ok(/would not open the name/.test(x.warn) && /doh-blocked → doh-blocked/.test(x.text) && !/allow-rule/.test(x.text), 'Always allow for encrypted DNS: it stays refused, and the plan says so');
  x = await rule('Always block', 'pool.ntp.org');
  ok(/would not block the name/.test(x.warn) && /always lets it pass/.test(x.warn) && /floor → floor/.test(x.text), 'Always block for a name that devices need: it stays open, and the plan says so');
  ok(/your Shield settings allow/.test((await rule('Always block', 'mask.icloud.com')).warn), 'Always block for a name that Shield only reports: the same');
  newer = true;
  x = await rule('Always allow', 'dns.google');
  ok(/would not open the name/.test(x.warn) && !/not take effect/.test(x.warn) && /doh-blocked → doh-blocked/.test(x.text), 'a device that gives the reason itself: the page gives one reason, not two');
  ok(/Shield refuses this name already/.test((await rule('Always block', 'dns.google')).warn), 'Always block for a name that is refused already: changes nothing');
  ok(/Shield lets this name pass already/.test((await rule('Always allow', 'pool.ntp.org')).warn), 'Always allow for a name that always passes: changes nothing');
  x = await rule('Always block', 'shop.example');
  ok(x.warn === '' && /allowed → blocked/.test(x.text), 'an ordinary name: no warning');

  // A rule without effect, in the list: the device's reason in plain words, and a reason that the page does not know as it is.
  const why = ['signed DEVICES.TXT line (pinned)', "Shield decides this name before the owner's rules", 'signed allow list, or a temporary exception', 'confirmed malicious (threat-intel IOC or malware / phishing list)'];
  const source = kernel('ownerapi.rs') + shield;
  ok(why.every((w) => source.includes(`"${w}"`)), 'kernel: gives these four reasons');
  kept = [...why, 'something new'].map((w, i) => ({ seq: i + 1, kind: 'shield_block', target: `n${i}.example`, value: 'block', effective: false, shadowed_by: w }));
  await go('/protect/firewall', 1000);
  await seen(page.locator('.obs-table .go-state--down').nth(4), 5000);
  const said = (await page.locator('.obs-table .go-state--down').allTextContents()).map((w) => w.trim());
  ok(said.length === 5 && said.every((w) => w.startsWith('No effect: ')) && !said.some((w) => why.some((k) => w.includes(k))) && said[4] === 'No effect: something new', 'the list of rules says in plain words why a rule has no effect');

  // The timeline leads to the form for alerts.
  await go('/observe/events', 800);
  ok(await page.locator('a:has-text("Set up alerts")').getAttribute('href') === '/automate/playbooks', 'Timeline: "Set up alerts" leads to the page with the form');
  await page.unroute('**/api/**');
}
