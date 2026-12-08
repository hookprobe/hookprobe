// Unit tests for src/store/deviceAnswer.ts against objects the device's harness wrote
// (tests/unit/fixtures/device-answer/*.json; os/conductor/conductor-mock/tests/ui_fixtures.rs keeps
// them equal to what `conductor_core::view::render` writes).
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { answerView, isModelText, isPending, notReadyText, parseDeviceAnswer, parseStep, verdictText } from '../../src/store/deviceAnswer.ts';

const DIR = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'device-answer');
const raw = (name: string): unknown => JSON.parse(readFileSync(join(DIR, `${name}.json`), 'utf8'));
const read = (name: string) => parseDeviceAnswer(raw(name))!;

test('every object the harness writes is read, and none is shown blank', () => {
  const names = readdirSync(DIR).filter((f) => f.endsWith('.json')).map((f) => f.replace(/\.json$/, ''));
  assert.ok(names.length >= 9);
  for (const n of names) {
    const a = parseDeviceAnswer(raw(n));
    assert.ok(a, n);
    const v = answerView(a!);
    assert.ok(v.text.length > 0 && v.heading.length > 0 && v.decided.length > 0, n);
    assert.notEqual(a!.outcome, 'unknown', n);
  }
});

test('a verified answer is the model’s words and the rule’s verdict', () => {
  const a = read('verified-rule-agrees');
  assert.equal(isModelText(a), true);
  const v = answerView(a);
  assert.equal(v.speaker, 'model');
  assert.equal(v.text, 'One device contacted 40 hosts on port 22 within ten minutes.');
  assert.deepEqual([v.verdict, v.verdictBy], ['Suspicious', 'rule']);
  assert.ok(v.decided.startsWith('Decided by a rule of this device'));
  assert.deepEqual(v.rows.find(([k]) => k === 'Evidence cited'), ['Evidence cited', 'F1, F2']);
  assert.deepEqual(v.rows.find(([k]) => k === 'Model'), ['Model', 'on this device · 5a5a5a5a5a5a5a5a']);
  // The model agreed, so its reading is not repeated as a second row.
  assert.equal(v.rows.some(([k]) => k === "The model's reading"), false);
});

test('when the model and the rule differ, the rule’s verdict is the one shown as a verdict', () => {
  const v = answerView(read('verified-rule-differs'));
  assert.deepEqual([v.verdict, v.verdictBy], ['Suspicious', 'rule']);
  assert.deepEqual(v.rows.find(([k]) => k === "The model's reading"), ["The model's reading", 'Looks harmless · not a decision']);
  assert.deepEqual(v.rows.find(([k]) => k === 'Check of the answer'), ['Check of the answer', 'conflict']);
  assert.equal(v.warnings.length, 2);
});

test('with no rule, the model’s reading is named as the model’s and never as a decision', () => {
  const v = answerView(read('verified-no-rule'));
  assert.deepEqual([v.verdict, v.verdictBy], ['Not enough evidence', 'model']);
  assert.equal(v.rows.some(([k]) => k === 'Verdict'), false);
  assert.ok(v.decided.includes('not a decision'));
});

test('an answer that did not pass is the device’s sentence, with no model text and no confidence', () => {
  const a = read('verified-not-shown');
  assert.equal(isModelText(a), false);
  const v = answerView(a);
  assert.equal(v.speaker, 'device');
  assert.equal(v.text, "The model's answer did not pass the device's checks and is not shown.");
  assert.equal(v.rows.some(([k]) => k === "The model's confidence"), false);
  assert.deepEqual(v.rows.find(([k]) => k === 'Check of the answer'), ['Check of the answer', 'rejected']);
});

test('endings where no model answered say so', () => {
  for (const n of ['refused-no-detection', 'refused-no-worker', 'aborted-deadline']) {
    const a = read(n);
    const v = answerView(a);
    assert.equal(v.speaker, 'device', n);
    assert.equal(a.model, 'none (answered by the device)', n);
    assert.equal(v.rows.some(([k]) => k === 'Model'), false, n);
  }
  const r0 = answerView(read('refused-no-detection'));
  assert.deepEqual([r0.verdict, r0.verdictBy], ['Not enough evidence', 'rule']);
  assert.deepEqual(r0.rows.find(([k]) => k === 'Suggested next step'), ['Suggested next step', 'Keep watching']);
  assert.equal(answerView(read('aborted-deadline')).text, 'The job did not finish: the job reached its deadline.');
});

test('an investigation lists what it did and shows no result text', () => {
  const cleared = answerView(read('investigated-cleared'));
  assert.equal(cleared.speaker, 'device');
  assert.deepEqual(cleared.steps, [{ call: 1, afterResult: false, text: 'lookup_reputation R1 → ran → finding clears → stop: cleared by the tool' }]);
  const mixed = answerView(read('investigated-mixed'));
  assert.equal(mixed.steps.length, 2);
  assert.deepEqual(mixed.steps[1], { call: 2, afterResult: true, text: 'no check asked → stop: nothing more asked' });
  assert.ok(mixed.text.startsWith('A check found a harmless explanation'));
  assert.ok(mixed.decided.startsWith('Nothing was decided here'));
});

test('anything that is not the harness’s object is refused or reduced, never invented', () => {
  for (const bad of [null, 42, 'text', [], {}, { explanation: { why: 'x' } }]) assert.equal(parseDeviceAnswer(bad), null);
  // A planner-shaped answer without the extras still reads, as the device's words with no verdict.
  const plain = parseDeviceAnswer({ answer: 'hello', explanation: { why: 'w', confidence: 250, model: 'http://x::m' }, change: null, warnings: ['a', 7] })!;
  assert.deepEqual([plain.outcome, plain.confidence, plain.warnings, isModelText(plain)], ['unknown', 100, ['a'], false]);
  assert.equal(answerView(plain).verdictBy, 'nobody');
  // Ids that are not ids are dropped; a claimed model verdict does not become the device's.
  const odd = parseDeviceAnswer({ answer: 'x', outcome: 'verified', decided_by: 'model', verdict: null, model_verdict: 'malicious', evidence: ['F1', '<b>', 'F999999'], entities: ['H1', 'evil.example'], steps: ['nonsense', 'call 1: ok'] })!;
  assert.deepEqual([odd.decidedBy, odd.evidence, odd.entities], ['nobody', ['F1'], ['H1']]);
  assert.equal(answerView(odd).verdictBy, 'model');
  assert.equal(answerView(odd).steps.length, 1);
  assert.equal(parseStep('call x: y'), null);
  assert.equal(verdictText(null), 'No verdict');
  assert.ok(notReadyText(undefined).includes('does not explain incidents'));
  assert.equal(notReadyText('  The device says so.  '), 'The device says so.');
});

test('a reply that says the job is still running is told apart from an answer', () => {
  assert.equal(isPending({ pending: true }), true);
  for (const no of [{ pending: 'true' }, { pending: false }, {}, null, 'pending', raw('verified-rule-agrees')]) assert.equal(isPending(no), false);
  // A pending reply is not an answer: nothing is shown from it.
  assert.equal(parseDeviceAnswer({ pending: true }), null);
});
