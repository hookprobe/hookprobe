// Unit tests for src/store/wifiCalibrationText.ts: chanspec decoding (the chanspecs seen on CM5 metal, ADR 0073 Phase 1),
// the window label, and the plain-words line for each record heqk's hal::ari::CalLog::write_json emits.
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chanspecLabel, windowLabel, recordText, type CalRecord } from '../../src/store/wifiCalibrationText.ts';

test('chanspecs from the CM5 metal audit decode to channel, width and band', () => {
  assert.equal(chanspecLabel(0xe02a), 'ch 36 · 80 MHz · 5 GHz'); // boot ACS choice
  assert.equal(chanspecLabel(0xe12a), 'ch 40 · 80 MHz · 5 GHz'); // the same-block CSA target
  assert.equal(chanspecLabel(0xd826), 'ch 36 · 40 MHz · 5 GHz');
  assert.equal(chanspecLabel(0xd926), 'ch 40 · 40 MHz · 5 GHz');
  assert.equal(chanspecLabel(0xd02c), 'ch 44 · 20 MHz · 5 GHz');
  assert.equal(chanspecLabel(0xe03a), 'ch 52 · 80 MHz · 5 GHz'); // DFS block
  assert.equal(chanspecLabel(0x1006), 'ch 6 · 20 MHz · 2.4 GHz');
  assert.equal(chanspecLabel(0), '—');
});

test('the window reads as the operator decided it (weekly unless AP and monitor run together)', () => {
  assert.equal(windowLabel({ period_days: 7, dow: 0, start_min: 180, window_min: 60, tz_offset_s: 0 }), 'Weekly, Sunday 03:00 UTC');
  assert.equal(windowLabel({ period_days: 1, dow: 0, start_min: 180, window_min: 60, tz_offset_s: 7200 }), 'Daily, 03:00 UTC+2');
});

const base: CalRecord = {
  at: 1790000000, trigger: 'scheduled', from: 0xe02a, quality: 'modelled', candidates: 9, active_clients: 0,
  current: { lo: 1, hi: 2 }, best: { chanspec: 0xe03a, lo: 3, hi: 4 }, decision: 'keep', reason: 'below_min_improvement', outcome: null,
};

test('every decision and outcome reads in plain words', () => {
  assert.equal(recordText(base), 'scheduled: kept ch 36 · 80 MHz · 5 GHz — no channel was clearly better');
  assert.equal(recordText({ ...base, reason: 'clients_active' }), 'scheduled: kept ch 36 · 80 MHz · 5 GHz — skipped: clients were active');
  // The owner chose the channel: the weekly check and "Check now" keep it (the kernel's reason `owner_channel`).
  assert.equal(recordText({ ...base, reason: 'owner_channel' }), 'scheduled: kept ch 36 · 80 MHz · 5 GHz — you chose this channel');
  assert.equal(recordText({ ...base, trigger: 'operator', reason: 'owner_channel' }), 'on request: kept ch 36 · 80 MHz · 5 GHz — you chose this channel');
  // A reason the page has no words for is shown as the device wrote it, never dropped.
  assert.equal(recordText({ ...base, reason: 'something_new' }), 'scheduled: kept ch 36 · 80 MHz · 5 GHz — something_new');
  const moved: CalRecord = { ...base, trigger: 'operator', decision: 'change', reason: undefined, to: 0xe03a, method: 'restart', forced: false };
  assert.equal(recordText(moved), 'on request: restarted on ch 52 · 80 MHz · 5 GHz (from ch 36 · 80 MHz · 5 GHz) — in progress');
  assert.match(recordText({ ...moved, outcome: { result: 'committed', recover_s: 6 } }), /— kept; devices back in 6 s$/);
  assert.match(recordText({ ...moved, outcome: { result: 'rolled_back', why: 'radar' } }), /— went back: radar was detected on the channel$/);
  assert.match(recordText({ ...moved, outcome: { result: 'yielded', why: 'self_heal' } }), /— stopped: Wi-Fi recovery took over$/);
  assert.match(recordText({ ...moved, method: 'csa', to: 0xd926, from: 0xd826 }), /switched without disconnecting ch 40 · 40 MHz/);
  assert.equal(recordText({ ...base, decision: 'halt', reason: 'not_in_regdomain' }), 'scheduled: Wi-Fi must stop — the country does not permit the current channel');
});
