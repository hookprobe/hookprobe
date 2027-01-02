// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The connection drops at the worst moment. A request whose answer is lost may have been carried out, so the page never
// says "nothing changed" on a guess, never throws away the only copy of a key, and never leaves an upload open.
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createPrivateKey, createPublicKey, verify } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const PKCS8 = Buffer.from('302e020100300506032b657004220420' + '6d'.repeat(32), 'hex');
const PEM = `-----BEGIN PRIVATE KEY-----\n${PKCS8.toString('base64')}\n-----END PRIVATE KEY-----\n`;
const TOOL = fileURLToPath(new URL('../../../../kernel/tools/policy-sign.py', import.meta.url));
const DEVICE = '00112233445566778899aabbccddeeff', PASS = 'a rotation passphrase';
// as the device checks a change of the key (os/kernel/kernel/src/anchor/v4.rs, change_owner)
const signed = (key, message, signature) => verify(null, Buffer.concat(message), createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(key, 'hex')]), format: 'der', type: 'spki' }), Buffer.from(signature, 'hex'));
const gen = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const PUBHEX = createPublicKey(createPrivateKey({ key: PKCS8, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const st = { owner: PUBHEX, gen: 1, rotate: 'lost', chunk: 'lost', begun: 0, aborted: [], flight: null };
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'c', next_seq: 4 }));
    if (p === '/api/owner-key') return r.abort('connectionreset');
    if (p === '/api/config') return r.fulfill(json({ state: 'none', generation: 0, floor: 0, envelope: { format: 'HQMGMT1', device_id: '00'.repeat(16), epoch: '0102030405060708', next_seq: 5, generation: 0, digest: '00'.repeat(32), owner_enrolled: true } }));
    if (p === '/api/anchor/rotate') {
      st.sent = Object.fromEntries(new URLSearchParams(r.request().postData()));
      if (st.rotate === 'refused') return r.fulfill(json({ ok: false, refused: 'busy' }));
      if (st.rotate === 'done, lost') { st.owner = new URLSearchParams(r.request().postData()).get('public_key'); st.gen++; }
      return r.abort('connectionreset');
    }
    if (p === '/api/anchor') return r.fulfill(json({ vendor_key: null, owner_key: st.owner, owner_enrolled: true, owner_generation: st.gen, config_files_verified_by: 'owner', can: 'rotate', device_id: st.device ?? null, rotate_message: st.device ? 'HQROT2 || device_id || enrolled public_key || new public_key || generation u64 LE; or HQROT1' : 'HQROT1 || new public_key || generation u64 LE' }));
    if (p === '/api/upload' && m === 'GET') return r.fulfill(json({ store: true, chunk_max: 16384, recent: [], in_flight: st.flight, types: [{ type: 'shield_block', cap: 65536, generation: 1, source: 'store', applies: 'now' }, { type: 'ioc', cap: 65536, generation: 1, source: 'store', applies: 'now' }] }));
    if (p === '/api/upload/begin') {
      if (st.flight) return r.fulfill(json({ ok: false, refused: 'another upload is in flight' }));
      const f = new URLSearchParams(r.request().postData());
      st.flight = { id: `u${++st.begun}`, type: f.get('type'), size: Number(f.get('size')), received: 0, verified: false };
      return st.chunk === 'begin lost' ? r.abort('connectionreset') : r.fulfill(json({ ok: true, id: st.flight.id, chunk_max: 16384 }));
    }
    if (p === '/api/upload/chunk') return st.chunk === 'lost' ? r.abort('connectionreset') : r.fulfill(json({ ok: false, refused: 'test ends here' }));
    if (p === '/api/upload/abort') { const id = new URLSearchParams(r.request().postData()).get('id'); st.aborted.push(id); if (st.flight?.id === id) st.flight = null; return r.fulfill(json({ ok: true })); }
    return r.fulfill(json({}, 404));
  });

  // The password.
  await go('/admin/identity', 1200);
  await page.click('[aria-label="Settings"] >> text=Identity and access'); await page.waitForTimeout(300);
  const pw = page.locator('input[autocomplete="new-password"]');
  await pw.nth(0).fill('a brand new password'); await pw.nth(1).fill('a brand new password');
  await page.click('button:has-text("Change device password")'); await t.approve({ reason: 'yearly change', key: 'the old label password' });
  ok(await seen(page.locator('text=try the new password first'), 4000) && !(await vis(page.locator('text=Your password is unchanged'))), 'password: a lost answer is not "unchanged"');

  // An upload, dropped twice: while the file is on its way, and when it begins.
  const send = async () => {
    await page.click('[aria-label="Settings"] >> text=Signed packs'); await page.waitForTimeout(200);
    await page.locator('input[type=file]').setInputFiles({ name: 'BLOCK.PACK', mimeType: 'application/octet-stream', buffer: Buffer.alloc(900, 7) });
    await page.click('button:has-text("Upload and verify")'); await t.approve({ key: 'label' });
  };
  await send();
  ok(await seen(page.locator('text=The connection dropped while the file was being sent. Nothing changed'), 5000) && st.aborted.join() === 'u1' && !st.flight, 'upload: a dropped one is ended on the device, so it does not block the next');
  st.chunk = 'begin lost';
  await send(); await page.waitForTimeout(800);
  ok(st.aborted.join() === 'u1,u2' && !st.flight, 'upload: so is one whose first answer was lost');
  st.chunk = 'refused';
  await send();
  ok(await seen(page.locator('text=Refused while uploading: test ends here'), 5000) && st.begun === 3, 'upload: the next one begins at once');

  // The signing key.
  await page.click('[aria-label="Settings"] >> text=Signing key'); await page.waitForTimeout(300);
  await page.click('text=Import a backup'); await page.fill('textarea', PEM);
  const card = page.locator('.pcard[aria-label="Signing key"]');
  await card.locator('button:text-is("Import")').click(); await page.waitForTimeout(800);
  const rotate = async () => {
    await card.locator('label:has-text("Backup passphrase") input').last().fill(PASS);
    await card.locator('label:has-text("Repeat it") input').fill(PASS);
    await card.locator('button:has-text("Rotate the signing key")').click();
    const [d] = await Promise.all([page.waitForEvent('download'), t.approve()]);
    return d;
  };
  st.rotate = 'refused';
  await rotate();
  ok(await seen(card.locator('text=your current key is unchanged'), 8000) && await vis(card.locator(`text=${PUBHEX}`)), 'rotation refused: the current key stays, and the backup is named as not in use');
  st.rotate = 'lost';
  await rotate();
  ok(await seen(card.locator('text=The device still trusts your current key'), 8000) && await vis(card.locator(`text=${PUBHEX}`)), 'rotation that never arrived: the device is asked, and the current key stays');
  st.rotate = 'done, lost';
  const d = await rotate();
  for (let i = 0; i < 80 && st.gen === 1; i++) await page.waitForTimeout(100);   // the download comes before the request
  ok(d.suggestedFilename() === 'owner-signing-key-2.pem' && /ENCRYPTED PRIVATE KEY/.test(readFileSync(await d.path(), 'utf8')), 'rotation: the encrypted backup is saved before the device is asked');
  ok(await seen(card.locator(`text=${st.owner}`), 8000) && st.owner !== PUBHEX && await seen(card.locator('text=the device now trusts the new key'), 8000), 'rotation done, answer lost: this browser takes the new key that the device trusts');
  const old = st.sent, to = Buffer.from(old.public_key, 'hex');
  ok(signed(PUBHEX, [Buffer.from('HQROT1'), to, gen(2)], old.signature) && signed(old.public_key, [Buffer.from('HQENR1'), to], old.proof), 'rotation on an older image: the order of before, which names no device');

  // An image that takes an order for one device gets that one.
  st.device = DEVICE;
  await go('/admin/identity', 1200);
  await page.click('[aria-label="Settings"] >> text=Signing key'); await page.waitForTimeout(300);
  const before = st.owner, d2 = await rotate();
  for (let i = 0; i < 80 && st.gen === 2; i++) await page.waitForTimeout(100);
  const s = st.sent, order = [Buffer.from('HQROT2'), Buffer.from(DEVICE, 'hex'), Buffer.from(before, 'hex'), Buffer.from(s.public_key, 'hex'), gen(3)];
  ok(st.gen === 3 && signed(before, order, s.signature) && signed(s.public_key, order, s.proof), 'rotation: both keys sign one order, and it names the device and the old key');
  ok(await seen(card.locator(`text=${s.public_key}`), 8000), 'rotation: the new key is the one in this browser');
  let py = false;
  try { execFileSync('python3', ['-I', '-c', 'import cryptography'], { stdio: 'ignore' }); py = true; } catch { /* not installed */ }
  if (py) {
    const dir = mkdtempSync(join(tmpdir(), 'hp-rot-'));
    writeFileSync(join(dir, 'old.pem'), readFileSync(await d.path())); writeFileSync(join(dir, 'new.pem'), readFileSync(await d2.path()));
    const out = execFileSync('python3', ['-I', TOOL, 'rotate', join(dir, 'old.pem'), join(dir, 'new.pem'), '3', DEVICE], { encoding: 'utf8', env: { ...process.env, HQ_KEY_PASSPHRASE: PASS } });
    ok(out === `public_key=${s.public_key}\nproof=${s.proof}\ngeneration=3\nsignature=${s.signature}\n`, 'rotation: byte for byte what policy-sign.py rotate makes of the two backups');
  } else console.log('  note  lost-answers: python cryptography not installed — byte-for-byte check vs policy-sign.py skipped');
}
