// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/theme.ts: which theme a stored choice draws. Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { drawn, readTheme } from '../../src/store/theme.ts';

test('an unknown or missing choice is dark', () => {
  for (const v of [null, '', 'dark', 'sepia', 'LIGHT']) assert.equal(readTheme(v), 'dark');
  assert.equal(readTheme('light'), 'light');
  assert.equal(readTheme('system'), 'system');
});

test('only "system" looks at the system', () => {
  assert.deepEqual([drawn('dark', true), drawn('light', false), drawn('system', true), drawn('system', false)], ['dark', 'light', 'light', 'dark']);
});
