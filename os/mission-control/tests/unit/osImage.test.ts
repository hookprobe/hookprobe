// Unit tests for src/store/osImage.ts: what Mission Control says about an update image before it sends it. The two numbers are
// the kernel's, so they are read from its source here. Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { imageProblem, LOADER_BYTES } from '../../src/store/osImage.ts';

const abi = readFileSync(new URL('../../../kernel/boot-abi/src/lib.rs', import.meta.url), 'utf8');
const num = (name: string) => BigInt(new RegExp(`pub const ${name}: \\w+ = (0x[0-9a-fA-F_]+);`).exec(abi)![1].replaceAll('_', ''));
const sha = async (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

/** An image as `heqk8.img` is laid out: the boot loader and its padding, then the header of the system. */
const image = (loader: number, magic = num('PAYLOAD_MAGIC')) => { const f = new Uint8Array(Number(num('HBOOT_PAYLOAD_OFFSET')) + 9000); f.fill(loader, 0, 700_000); new DataView(f.buffer).setBigUint64(Number(num('HBOOT_PAYLOAD_OFFSET')), magic, true); return f; };
const ours = await sha(image(7).subarray(0, LOADER_BYTES));

test('an image with the boot loader of the device goes on', async () => {
  assert.equal(LOADER_BYTES, Number(num('HBOOT_PAYLOAD_OFFSET')));
  assert.equal(await imageProblem(image(7), ours, sha), null);
  assert.equal(await imageProblem(image(7), ours.toUpperCase(), sha), null);
});

test('another boot loader is named before anything is sent, also when one byte of the padding differs', async () => {
  assert.match((await imageProblem(image(8), ours, sha))!, /different boot loader/);
  const f = image(7); f[LOADER_BYTES - 1] = 1;
  assert.match((await imageProblem(f, ours, sha))!, /different boot loader/);
});

test('without the hash of the device only the device can compare', async () => {
  for (const none of [null, undefined, '']) assert.equal(await imageProblem(image(8), none, sha), null);
});

test('a file that is no update is called that, not an update with another boot loader', async () => {
  for (const f of [new Uint8Array(0), new Uint8Array(600), new Uint8Array(6 << 20), image(7, 0n), image(7).subarray(0, LOADER_BYTES + 7)])
    assert.match((await imageProblem(f, ours, sha))!, /not an update/);
});
