// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/sha256.ts: the pure SHA-256 gives the FIPS 180-4 known answers.
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256Pure, sha256HexSync } from '../../src/store/sha256.ts';

const ABC = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';

test('the empty string', () => {
  assert.equal(sha256HexSync(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('a one-block message', () => {
  assert.equal(sha256HexSync('abc'), ABC);
});

test('a message that pads to two blocks', () => {
  assert.equal(
    sha256HexSync('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
  );
});

test('sha256Pure returns the 32 digest bytes', () => {
  const digest = sha256Pure(new Uint8Array([0x61, 0x62, 0x63]));
  assert.equal(digest.length, 32);
  assert.equal([...digest].map((b) => b.toString(16).padStart(2, '0')).join(''), ABC);
});
