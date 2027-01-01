// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readPackage } from '../../src/store/websiteFile.ts';

const file = (generation: bigint, size = 9000): Uint8Array => {
  const b = new Uint8Array(size + 8), v = new DataView(b.buffer, 8);
  b.set(new TextEncoder().encode('HQPAGES1'), 8); b.set(new TextEncoder().encode('HQSITE1\0'), 8 + 8192);
  v.setBigUint64(8200, generation, true); v.setBigUint64(8208, BigInt(size - 8192), true);
  return b.subarray(8); // not at the start of its buffer
};

test('the generation of a signed website, as the kernel reads it, with every digit', () => {
  assert.deepEqual(readPackage(file(4n)), { generation: 4n });
  assert.deepEqual(readPackage(file(2n ** 63n + 1n)), { generation: 2n ** 63n + 1n });
});

test('another file, one without its package, and one that was cut off are not sent', () => {
  const other = file(4n); other[8192] = 0;
  for (const b of [new Uint8Array(0), new Uint8Array(9000), file(4n).subarray(0, 8192), other]) assert.deepEqual(readPackage(b), { why: 'This file is not a signed website.' });
  assert.deepEqual(readPackage(file(4n).subarray(0, 8999)), { why: 'This file is not complete. Copy it again.' });
});
