// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { allAnswers, answersCsv, answersOf, byRule } from '../../src/store/ownerAnswers.ts';

const det = (rule_id: number, rule_msg: string, label?: unknown, ts = 1795000000) =>
  ({ id: 'det:heqk:1', ts, rule_id, rule_msg, category: '', severity: 2, mitre: '', src_ip: '10.0.0.7', dst_ip: '203.0.113.9', dst_port: 1, confidence: 0.8, label });
const inc = (title: string, device_ip: string, label: unknown = { verdict: 'right', reason: 'other', at: 5, clock: false }) =>
  ({ id: `inc:heqk:${device_ip}`, ts: 1795000000, title, device_ip, priority: '', status: '', threat_score: 0, label });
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

test('an answer in two lists counts once, and an older one keeps its rule', () => {
  const own = (at: number, x = {}) => ({ verdict: 'wrong', reason: 'own_device', at, clock: true, ...x });
  const kept = (rule: number | null, seen: number | null, label: object, x = {}) => ({ about: 'detection', rule, seen, ...label, ...x });
  const a = own(1795000300), b = own(1795000400), early = own(50, { clock: false });
  const listed = [det(1200113, 'Port scan (PASS, suspicious)', a, 1795000001.999), det(1200113, 'Port scan (PASS, suspicious)', undefined), det(1200007, 'Flood (DROP, confirmed)', early, 44.5)];
  const all = allAnswers(listed, [inc('Port scan from 10.0.0.7 (1 detections)', '10.0.0.7')], [
    kept(113, 1795000002, a), // the listed one: read back after a restart, a millisecond later and so in the next second
    kept(113, 1795000001, b), // the same rule and second, answered at another time: another device's, no longer listed
    kept(150, 1794000000, a), // the same second of the owner, another rule
    kept(null, null, early), // without a clock the device knows neither rule nor time
    { about: 'incident', rule: null, seen: null, verdict: 'right', reason: 'other', at: 5, clock: false },
    { about: 'incident', rule: null, seen: null, verdict: 'right', reason: 'other', at: 1794000000, clock: true },
    kept(1, 1, own(9, { verdict: 'maybe' })), { about: 'x' }, null,
  ]);
  assert.deepEqual(byRule(all), [
    { rule: 1200113, what: 'Port scan', right: 0, wrong: 2, unsure: 0 }, { rule: 1200007, what: 'Flood', right: 0, wrong: 1, unsure: 0 }, { rule: 1200150, what: '', right: 0, wrong: 1, unsure: 0 }]);
  assert.equal(all.filter((x) => x.about === 'incident').length, 2);
  assert.equal(allAnswers(listed, []).length, 2, 'a device without the third list');
});

test('with the number of the detection, two answers that look the same are told apart', () => {
  const k = { about: 'detection', rule: 7, seen: 1795000000, ...wrong, clock: true };
  const d = { ...det(1200007, 'Scan', wrong), id: 'det:heqk:5' };
  assert.equal(allAnswers([d], [], [{ ...k, id: 'det:heqk:5' }]).length, 1);
  assert.equal(allAnswers([d], [], [{ ...k, id: 'det:heqk:5' }, { ...k, id: null }]).length, 2);
});

test('the list as the kernel writes it (render_answers, #3521)', () => {
  // word for word the text that the kernel's own self-test expects; the incident's has the clock
  const text = '{"kept":"the newest 64 across restarts","answers":[{"about":"detection","id":"det:heqk:2","rule":113,"seen":1800000001,"verdict":"right","reason":"other","at":1,"clock":false},{"about":"incident","id":null,"rule":null,"seen":null,"verdict":"right","reason":"other","at":1800000300,"clock":true}]}';
  const { answers } = JSON.parse(text);
  const d = { ...det(1200113, 'Port scan', { verdict: 'right', reason: 'other', at: 1, clock: false }, 1800000001.25), id: 'det:heqk:2' };
  const i = inc('Port scan', '10.0.0.7', { verdict: 'right', reason: 'other', at: 1800000300, clock: true });
  assert.deepEqual(allAnswers([d], [i], answers).map((a) => [a.about, a.rule]), [['detection', 1200113], ['incident', null]], 'both are listed: once each');
  assert.deepEqual(allAnswers([], [], [{ ...answers[0], id: null }]).map((a) => [a.rule, a.what]), [[1200113, '']], 'no longer listed: the rule stays');
});

test('an older answer has the name of its rule when the device sends it', () => {
  const k = { about: 'detection', id: null, rule: 115, seen: 1795000000, ...wrong, clock: true };
  const [named] = allAnswers([], [], [{ ...k, what: 'Resource-exhaustion shed', severity: 3 }]);
  assert.deepEqual([named.what, named.severity], ['Resource-exhaustion shed', 3]);
  assert.match(answersCsv([named]), /detection,1200115,Resource-exhaustion shed,3,,/);
  const [bare] = allAnswers([], [], [k]);
  assert.deepEqual([bare.rule, bare.what, bare.severity], [1200115, '', null], 'a device that does not send it');
  // an incident's text could hold an address: nothing of it is taken, whatever the device sends
  const [i] = allAnswers([], [], [{ ...k, about: 'incident', rule: null, seen: null, what: 'Port scan from 10.0.0.7', severity: 1 }]);
  assert.deepEqual([i.what, i.severity], ['', null]);
});
