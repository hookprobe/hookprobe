// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A log server after setup. Setup leaves a bundle without a firewall in force, and from then on the device refuses the single
// file, so this needed a reset. A policy section replaces the boot card's file as a whole, so the page sets the line only
// where nothing can get lost (answer of the kernel side, 2027-01-01).
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';

const DEV = '00112233445566778899aabbccddeeff';
const PKCS8 = Buffer.from('302e020100300506032b657004220420' + '6e'.repeat(32), 'hex');
const PEM = `-----BEGIN PRIVATE KEY-----\n${PKCS8.toString('base64')}\n-----END PRIVATE KEY-----\n`;
const PUBHEX = createPublicKey(createPrivateKey({ key: PKCS8, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const st = { chunks: [], policy: null, file: 'none' };
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/anchor') return r.fulfill(json({ vendor_key: null, owner_key: PUBHEX, owner_enrolled: true, owner_generation: 1, config_files_verified_by: 'owner', can: 'rotate', device_id: DEV, state: 'protected' }));
    if (p === '/api/network') return r.fulfill(json({ available: true, lan: { ip: '10.99.0.1', prefix: 24, cidr: '10.99.0.0/24' }, policy: { state: st.file, generation: 0 } }));
    if (p === '/api/config') return r.fulfill(json({ state: 'committed', generation: 3, floor: 3, on_trial: false, needs_confirm: false, window_s: 300, elapsed_s: 0, auto_rollback: true, health: '',
      sections: { wan: { present: true, digest: 'aa' }, wifi: { present: true, digest: 'bb' }, policy: { present: !!st.policy, digest: st.policy ? 'cc' : null } }, policy_text: st.policy, wan_keys: { mode: 'dhcp' }, wifi_keys: { ssid: 'Popescu-Home', security: 'wpa3-transition', psk_set: true },
      envelope: { format: 'HQMGMT1', device_id: DEV, epoch: '0102030405060708', next_seq: 5, generation: 3, digest: '00'.repeat(32), owner_enrolled: true } }));
    if (p === '/api/upload' && m === 'GET') return r.fulfill(json({ store: true, chunk_max: 16384, in_flight: st.inFlight ?? null, recent: [], types: [{ type: 'config', cap: 16384, generation: 3, source: 'upload', applies: 'live' }] }));
    if (p === '/api/upload/begin') { st.chunks = []; return r.fulfill(json({ ok: true, id: 'u1', chunk_max: 16384 })); }
    if (p === '/api/upload/chunk') { st.chunks.push(r.request().postDataBuffer()); return r.fulfill(json({ ok: true })); }
    if (p === '/api/upload/finish') { const box = Buffer.concat(st.chunks); st.inFlight = { id: 'u1', type: 'config', size: box.length, received: box.length, verified: true, type_code: 9, generation: 4, digest: createHash('sha256').update(box.subarray(512)).digest('hex') }; return r.fulfill(json({ ok: true, verified: true, generation: 4, active_generation: 3 })); }
    if (p === '/api/upload/activate') { st.inFlight = null; return r.fulfill(json({ ok: true, activated: true, applies: 'live', reboot_required: false, needs_confirm: false, generation: 4 })); }
    return r.fulfill(json({}, 404));
  });
  await go('/admin/identity', 1200);
  await page.click('[aria-label="Settings"] >> text=Signing key'); await page.waitForTimeout(300);
  await page.click('text=Import a backup'); await page.fill('textarea', PEM);
  await page.click('.pcard[aria-label="Signing key"] button:text-is("Import")'); await page.waitForTimeout(800);

  const card = page.locator('[aria-label="Log server"]'), address = card.locator('input').first(), drawer = page.locator('.drawer', { hasText: 'Apply all three together' });
  const problems = async () => (await page.locator('[aria-label="Problems"]').innerText().catch(() => '')) ?? '';

  await go('/protect/policies', 1800);
  ok(await seen(address, 5000) && await vis(card.locator('text=not encrypted')), 'after setup: the field is there, and says that it is plain UDP');
  await address.fill('10.99.0.20'); await page.waitForTimeout(200);
  ok(/cannot send to an address in its own network/.test(await problems()), 'an address in its own network: said, because nothing would arrive');
  await address.fill('192.0.2.20'); await card.locator('select').selectOption('mgmt'); await page.waitForTimeout(200);
  ok(/has no management network/.test(await problems()), 'the management network: refused on a device that has none');
  await card.locator('select').selectOption('wan'); await page.waitForTimeout(200);
  ok(await problems() === '' && await vis(page.locator('text=Only the log server is sent. The rules below are an example and are not.')), 'the example rules are not sent along, and the page says so');
  await page.click('button:has-text("Review and apply live")');
  await seen(drawer, 5000);
  ok(await vis(drawer.locator('pre', { hasText: 'export syslog 192.0.2.20 514 via wan' })) && !/MGMT_IN/.test(await drawer.innerText()), 'review: the one line, and no rule');
  await drawer.locator('label:has-text("Wi-Fi password (again)") input').fill('correct horse battery');
  await drawer.locator('button:has-text("Sign and upload the bundle")').click(); await t.approve({ key: 'label-password-0001' }); await page.waitForTimeout(1500);
  const sent = Buffer.concat(st.chunks).toString('latin1');
  ok(/export syslog 192\.0\.2\.20 514 via wan\n/.test(sent) && !/acl |interface |route /.test(sent) && /ssid=Popescu-Home/.test(sent), 'sent: internet, Wi-Fi and the one line');

  st.policy = 'acl WAN_IN default drop\ntunnel pop 203.0.113.9 full\nexport syslog 192.0.2.20 514 via wan\n'; st.file = 'signed';
  await go('/protect/policies', 1800);
  ok(await seen(address, 5000) && await address.inputValue() === '192.0.2.20', 'in force: the field shows today\'s server, also beside statements that this editor cannot read');
  await address.fill('192.0.2.21'); await page.click('button:has-text("Review and apply live")'); await seen(drawer, 5000);
  const changes = (await drawer.locator('[aria-label="policy changes"]').innerText().catch(() => '')).replace(/\s+/g, ' ');
  ok(/− ?export syslog 192\.0\.2\.20 514 via wan \+ ?export syslog 192\.0\.2\.21 514 via wan/.test(changes) && !/acl|tunnel/.test(changes), 'another server: one line goes and one comes, every rule stays');

  st.policy = null;
  for (const file of ['signed', 'refused']) {
    st.file = file; await go('/protect/policies', 1800);
    ok(await seen(card.locator('text=a change from here would replace all of it'), 5000) && await address.count() === 0, `a firewall file on the boot card (${file}): not offered, with the reason`);
  }
  await page.unroute('**/api/**');
}
