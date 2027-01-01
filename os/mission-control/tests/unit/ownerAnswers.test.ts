// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { answersCsv, answersOf, byRule } from '../../src/store/ownerAnswers.ts';

const det = (rule_id: number, rule_msg: string, label?: unknown, ts = 1795000000) =>
  ({ id: 'det:heqk:1', ts, rule_id, rule_msg, category: '', severity: 2, mitre: '', src_ip: '10.0.0.7', dst_ip: '203.0.113.9', dst_port: 1, confidence: 0.8, label });
const inc = (title: string, device_ip: string) =>
  ({ id: `inc:heqk:${device_ip}`, ts: 1795000000, title, device_ip, priority: '', status: '', threat_score: 0, label: { verdict: 'right', reason: 'other', at: 5, clock: false } });
const wrong = { verdict: 'wrong', reason: 'own_device', at: 1795000300 };

test('only stored answers from the closed lists count, and the end of the text goes', () => {
  const a = answersOf([det(7, 'Scan (TCP) (DROP, confirmed)', wrong), det(7, 'Scan (TCP) (PASS, suspicious)', { ...wrong, verdict: 'unsure', reason: 'other' }), det(8, 'x'), det(9, 'y', { verdict: 'bad', reason: 'own_device' })], []);
  assert.deepEqual(byRule(a), [{ rule: 7, what: 'Scan (TCP)', right: 0, wrong: 1, unsure: 1 }]);
});

test('no title of an incident brings an address into the file', () => {
  const a = answersOf([], [inc('Port scan from 10.0.0.7 (3 detections)', '10.0.0.7'), inc('10.0.0.7 scans from 10.0.0.7 (1 detections)', '10.0.0.7'), inc('Something new about 10.0.0.7', '10.0.0.7'), inc('No source', '')]);
  assert.deepEqual(a.map((x) => x.what), ['Port scan', '', '', '']);
  assert.ok(!answersCsv(a).includes('10.0.0.7'));
  assert.deepEqual(byRule(a), []);
});

test('a time without a clock stays empty, and no cell is a formula', () => {
  const lines = answersCsv(answersOf([det(7, '=1+1, "x"', { ...wrong, at: 30, clock: false }, 44), det(8, 'Scan', wrong)], [])).split('\n');
  assert.equal(lines[1], `detection,7,"'=1+1, ""x""",2,0.8,"No, a false alarm",It is my own device,,`);
  assert.ok(lines[2].endsWith(',2026-11-18T11:06:40.000Z,2026-11-18T11:11:40.000Z'), lines[2]);
});
