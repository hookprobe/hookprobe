// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The log server as one line of the policy (src/store/configBuild.ts). Lines from os/kernel/hal/src/policy.rs and the
// parser's own cases in main.rs. Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkLogServer, logServerOf, withLogServer, NO_LOG_SERVER, type LogServer } from '../../src/store/configBuild.ts';

const S: LogServer = { ip: '192.0.2.20', port: '514', via: 'wan', json: false };
const RULES = 'acl MGMT_IN default drop\ninterface mgmt acl in MGMT_IN\ntunnel pop 203.0.113.9 full\n';

test('the line is read and written as the device reads it', () => {
  assert.deepEqual(logServerOf('HQPOL1\nexport syslog 192.168.200.10 514 via mgmt json\n'), { ip: '192.168.200.10', port: '514', via: 'mgmt', json: true });
  assert.equal(withLogServer('HQPOL1\n', S), 'HQPOL1\nexport syslog 192.0.2.20 514 via wan\n');
  assert.deepEqual(logServerOf(RULES), NO_LOG_SERVER);
});

test('every other line stays, and there is never a second server', () => {
  const once = withLogServer(RULES, S);
  assert.equal(once, RULES + 'export syslog 192.0.2.20 514 via wan\n');
  assert.equal(withLogServer(once, { ...S, ip: '192.0.2.21', json: true }), RULES + 'export syslog 192.0.2.21 514 via wan json\n');
  assert.equal(withLogServer(once, NO_LOG_SERVER), RULES);
});

test('what the device refuses, or would send nowhere, is said first', () => {
  const check = (o: Partial<LogServer>, mgmt = false) => checkLogServer({ ...S, ...o }, '10.99.0.0/24', mgmt).length;
  assert.equal(check({}), 0);
  for (const ip of ['logs.example', '0.0.0.0', '239.1.1.1', '255.255.255.255', '192.0.2']) assert.equal(check({ ip }), 1, ip);
  for (const port of ['0', '65536', '', 'x']) assert.equal(check({ port }), 1, port);
  assert.equal(check({ ip: '10.99.0.20' }), 1);
  assert.equal(check({ ip: '10.99.1.20' }), 0);
  assert.equal(check({ via: 'mgmt' }), 1);
  assert.equal(check({ via: 'mgmt' }, true), 0);
  assert.equal(check({ ip: '' }), 0);
});
