// Unit tests for the "now" side of a single internet file's review (src/store/configBuild.ts, wanNow). It was built from
// the edited form with a few fields put back, so a new gateway or DNS server stood on both sides as unchanged.
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildWan, lineDiff, wanFormFrom, wanNow, type WanForm } from '../../src/store/configBuild.ts';

const FORM: WanForm = { mode: 'static', ip: '192.0.2.10/24', gw: '192.0.2.254', dns: '192.0.2.53', pppoeUser: '', pppoePass: '', vlanOn: false, vlan: '', vlanOuter: '', pcp: '', mgmtOn: false, mgmtVlan: '', mgmtIp: '', mgmtGw: '', mgmtFloor: '' };
const DEV = { wan: { mode: 'static', ip: '192.0.2.10', gateway: '192.0.2.1', vlan: 0 } };
const changed = (now: string, form: WanForm) => lineDiff(now, buildWan(form)).filter((l) => l.kind !== 'unchanged').map((l) => `${l.kind === 'added' ? '+' : '-'}${l.text}`);

test('with the keys in force every changed key is in the review', () => {
  const keys = { mode: 'static', ip: '192.0.2.10/24', gw: '192.0.2.1', dns: '192.0.2.1' };
  const now = wanNow(keys, DEV, FORM);
  assert.deepEqual(changed(now.text, FORM), ['-gw=192.0.2.1', '-dns=192.0.2.1', '+gw=192.0.2.254', '+dns=192.0.2.53']);
  assert.deepEqual(now.unsaid, []);
  assert.deepEqual(changed(wanNow(keys, DEV, wanFormFrom(keys)).text, wanFormFrom(keys)), []);
});

test('without them: the gateway the device reports, and what it does not report is named', () => {
  const now = wanNow(null, DEV, FORM);
  assert.deepEqual(changed(now.text, FORM), ['-gw=192.0.2.1', '+gw=192.0.2.254', '+dns=192.0.2.53']);
  assert.deepEqual(now.unsaid, ['dns']);
});

test('an address with another number is a change; the unknown length of its prefix is not made up', () => {
  const now = wanNow(null, DEV, { ...FORM, ip: '192.0.2.11/25' });
  assert.match(now.text, /^ip=192\.0\.2\.10\/\?$/m);
});

test('a login is never shown as unchanged', () => {
  const f = { ...FORM, mode: 'pppoe' as const, pppoeUser: 'new@isp', pppoePass: 'secret' };
  const now = wanNow({ mode: 'pppoe', pppoe_user: 'old@isp', pppoe_pass_set: true }, DEV, f);
  assert.deepEqual(changed(now.text, f), ['-pppoe_user=old@isp', '-pppoe_pass=(current)', '+pppoe_user=new@isp', '+pppoe_pass=secret']);
  assert.deepEqual(now.unsaid, ['pppoe_pass']);
});
