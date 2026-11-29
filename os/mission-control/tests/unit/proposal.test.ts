// Unit tests for src/store/proposal.ts (Neuro M8, doc 57): the port must reproduce the doc 29 reference
// (tools/neuro_policy/hqprop.py) byte for byte on every golden vector, and keep its guards.
// Run: npm run test:unit   (Node's own test runner with type stripping; no extra dependency)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  RULES_V2, COMPILER_VER, checkRules, proposalsFromDevice, encode, approval, actionFor, provenance, ttlChoices,
  detClass, compile, REASON_MAX, type Proposal,
} from '../../src/store/proposal.ts';

const here = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(here, '../../../../tools/neuro_policy/vectors_v2.json'), 'utf8'));

test('rule table and compiler version equal the reference', () => {
  assert.equal(COMPILER_VER, V.compiler_ver);
  assert.deepEqual(RULES_V2, V.rules);
  checkRules(RULES_V2);
});

for (const v of V.vectors) {
  test(`vector: ${v.name}`, () => {
    if (v.error) {
      assert.throws(() => proposalsFromDevice(v.detections, v.devices, v.gateway), /not an identifier/);
      return;
    }
    const got = proposalsFromDevice(v.detections, v.devices, v.gateway);
    assert.deepEqual([...got.keys()], Object.keys(v.proposals).sort());
    for (const [src, want] of Object.entries<any>(v.proposals)) {
      const p = got.get(src)!;
      assert.deepEqual(p, want.prop);
      assert.equal(encode(p), want.text);
      assert.deepEqual(approval(p, p.ttl_s, p.issued_at), want.approve);
      assert.deepEqual(approval(p, 60, p.issued_at), want.approve_60);
    }
  });
}

test('hostile strings never reach a proposal', () => {
  const blob = JSON.stringify(V.vectors.map((v: any) => v.error ? null : [...proposalsFromDevice(v.detections, v.devices, v.gateway).values()]));
  assert.ok(!blob.includes('CANARY'));
});

const scan = (src: string, cls: string, ts = '1000.000', id = 'det:heqk:1') =>
  ({ id, ts, category: 'port_scan', rule_msg: `Port scan (DROP, ${cls})`, src_ip: src });

test('only the kernel confirmed classes count', () => {
  for (const c of ['observe', 'ratelimit', 'ratelimit_enforced', 'allowlisted', 'unknown', 'quarantine2']) {
    assert.equal(proposalsFromDevice([scan('10.0.0.9', c)], [], 'gw').size, 0, c);
  }
  assert.equal(detClass('Port scan (DROP, quarantine)\n'), 'unknown');
  assert.equal(detClass(null), 'unknown');
});

test('approval guards: expiry, TTL bounds, provenance length', () => {
  const p = proposalsFromDevice([scan('10.0.2.77', 'quarantine')], [], 'gw').get('10.0.2.77') as Proposal;
  assert.deepEqual(ttlChoices(p), [3600, 900, 60]);
  assert.throws(() => approval(p, 3601, 1000), /ttl/);
  assert.throws(() => approval(p, 59, 1000), /ttl/);
  assert.throws(() => approval(p, 60, 1000 + 1801), /expired/);
  assert.equal(approval(p, 60, 1000 + 1800).ttl, '60');
  assert.ok(provenance(p).length <= REASON_MAX);
  assert.deepEqual(actionFor(p), { kind: 'hold_ip', target: '10.0.2.77' });
});

test('random inputs: deterministic, session-only, never loosening', () => {
  let s = 7;
  const rnd = (n: number) => { s = (s * 1103515245 + 12345) % 2 ** 31; return s % n; };
  const cats = ['port_scan', 'signature', 'beaconing', 'exfiltration'];
  const cls = ['quarantine', 'framedrop', 'observe', 'ratelimit', 'unknown'];
  for (let k = 0; k < 2000; k++) {
    const dets = Array.from({ length: rnd(6) }, (_, i) => ({
      id: `det:heqk:${i}`, ts: `${1795000000 + rnd(99)}.000`, category: cats[rnd(4)],
      rule_msg: `x (DROP, ${cls[rnd(5)]})`, src_ip: `10.0.${rnd(3)}.${rnd(4)}`,
    }));
    const devs = Array.from({ length: rnd(4) }, (_, j) => ({ ip: `10.0.1.${j}`, mac: `02:00:00:00:01:0${j}` }));
    const a = proposalsFromDevice(dets, devs, 'gw');
    assert.deepEqual(a, proposalsFromDevice([...dets], [...devs], 'gw'));
    for (const p of a.values()) {
      assert.ok(p.action === 'hold_ip' || p.action === 'isolate_device');
      assert.equal(p.scope, 'session');
      assert.ok(p.ttl_s >= 60 && p.ttl_s <= 3600);
      encode(p);
    }
  }
});

test('classifier-only or DNA-only evidence never proposes', () => {
  const base = { gateway: 'gw', target: { kind: 'ip', id: '10.0.0.5', mac: '02:00:00:00:00:05' }, l0: [] };
  assert.equal(compile({ ...base, cls: { high: true, run: 'r', model: 'm' }, dna: {} }, RULES_V2, new Set(), 1), null);
  assert.equal(compile({ ...base, cls: null, dna: { novel_dest: true, record: 'd' } }, RULES_V2, new Set(), 1), null);
});
