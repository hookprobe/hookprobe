// Unit tests for src/store/keyBackup.ts: the encrypted signing-key backup (PBES2: PBKDF2-HMAC-SHA256 + AES-256-CBC).
// #2007: a wrong passphrase ends in valid CBC padding about 1 time in 256, so decrypt "succeeded" with garbage and the
// UI showed a raw importKey error instead of "Wrong passphrase" (the advanced-config spec failed now and then in g3).
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { wrapPkcs8, unwrapPkcs8, isPkcs8Der, isEncryptedPem } from '../../src/store/keyBackup.ts';

async function ed25519Pkcs8(): Promise<Uint8Array> {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  return new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
}

test('a real Ed25519 PKCS#8 key has the PKCS#8 shape', async () => {
  for (let i = 0; i < 8; i++) assert.equal(isPkcs8Der(await ed25519Pkcs8()), true);
});

test('random bytes never pass as PKCS#8 (what a lucky-padding wrong key decrypts to)', () => {
  // The decrypted plaintext of a wrong key is indistinguishable from random bytes of the key's length (48 for Ed25519).
  let passed = 0;
  for (let i = 0; i < 20000; i++) {
    const b = new Uint8Array(32 + (i % 40));
    crypto.getRandomValues(b);
    if (isPkcs8Der(b)) passed++;
  }
  assert.equal(passed, 0);
});

test('garbage that starts like a SEQUENCE is still refused', () => {
  const b = new Uint8Array(48);
  crypto.getRandomValues(b);
  b[0] = 0x30; b[1] = 46; // a SEQUENCE claiming the rest of the buffer, with random children
  let ok = 0;
  for (let i = 0; i < 5000; i++) {
    crypto.getRandomValues(b.subarray(2));
    if (isPkcs8Der(b)) ok++;
  }
  assert.equal(ok, 0);
  assert.equal(isPkcs8Der(new Uint8Array([0x30, 0x82, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), false, 'a length past the end is refused');
});

test('wrap then unwrap restores the key; a wrong passphrase says so', async () => {
  const der = await ed25519Pkcs8();
  const pem = await wrapPkcs8(der, 'correct horse staple');
  assert.equal(isEncryptedPem(pem), true);
  assert.deepEqual(await unwrapPkcs8(pem, 'correct horse staple'), der);
  await assert.rejects(unwrapPkcs8(pem, 'wrong passphrase'), /^Error: Wrong passphrase, or the backup is damaged\.$/);
});
