// Unit tests for src/store/refused.ts: the device's short answers in words. The answers are the kernel's, so they are read from
// its source: one that is renamed there would be shown raw again, and nobody would notice. Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { refusedText } from '../../src/store/refused.ts';

const kernel = (f: string) => readFileSync(new URL(`../../../kernel/kernel/src/${f}.rs`, import.meta.url), 'utf8');
const list = [...readFileSync(new URL('../../src/store/refused.ts', import.meta.url), 'utf8').matchAll(/^ {2}(?:'([^']+)'|(\w+)): '/gm)].map((m) => m[1] ?? m[2]);

test('every answer in the list is one that the device gives', () => {
  const src = kernel('actionapi') + kernel('ownerapi');
  assert.ok(list.length >= 7);
  for (const a of list) assert.ok(src.includes(`"${a}"`), a);
});

test('the password sentence holds for the limit of the device: five wrong tries, one minute', () => {
  const src = kernel('mcauth');
  assert.match(src, /const MAX_FAILS_PER_WINDOW: u32 = 5;/);
  assert.match(src, /const FAIL_WINDOW_MS: u64 = 60_000;/);
  assert.match(refusedText('re-authentication failed'), /five wrong tries, wait a minute/);
});

test('an answer that is not in the list is shown as it came, once', () => {
  assert.equal(refusedText('refused: something else is on trial'), 'The device refused it: something else is on trial');
  assert.equal(refusedText('size', 'The device refused the preview'), 'The device refused the preview: size');
  assert.equal(refusedText(undefined), 'The device refused it: it gave no reason');
});
