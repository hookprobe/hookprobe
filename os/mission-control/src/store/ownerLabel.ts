// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * ownerLabel — the owner's judgement on an incident or a detection (ADR 0089 D6 and Amendment A3).
 *
 * The device stores it as a `Declared` record with a verdict and a reason from two closed lists; no
 * free text exists anywhere in the path. Written with `POST /api/graph/label` (owner session, origin,
 * token). Read from the `label` field of the incident's or the detection's own answer.
 *
 * Shown only where `/api/capabilities` grants `graph_labels`: a device without the route never shows
 * the control (capabilities, not branches).
 */
export const LABEL_CAP = 'graph_labels';

export const VERDICTS = [
  ['right', 'Yes, it was right'],
  ['wrong', 'No, a false alarm'],
  ['unsure', 'Not sure'],
] as const;
export type Verdict = (typeof VERDICTS)[number][0];

export const REASONS = [
  ['own_device', 'It is my own device'],
  ['expected_service', 'A service I expect'],
  ['test_traffic', 'Test traffic'],
  ['real_attack', 'A real attack'],
  ['other', 'Something else'],
] as const;
export type Reason = (typeof REASONS)[number][0];

export interface OwnerLabel {
  verdict: Verdict;
  reason: Reason;
  /** Wall-clock seconds, or 0 when the device had no clock when the label was stored (`"clock":false`:
   *  its `at` counts from the device's start and is not a time of day, so it is not shown). */
  at: number;
}

const has = <T extends string>(list: readonly (readonly [T, string])[], v: unknown): v is T => list.some(([k]) => k === v);
const text = <T extends string>(list: readonly (readonly [T, string])[], v: T): string => list.find(([k]) => k === v)![1];

/** The `label` field of a device answer, or null: absent, or a value off the closed lists (never shown). */
export function parseLabel(raw: unknown): OwnerLabel | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  if (!has(VERDICTS, r.verdict) || !has(REASONS, r.reason)) return null;
  const at = r.clock !== false && typeof r.at === 'number' && Number.isFinite(r.at) && r.at > 0 ? Math.floor(r.at) : 0;
  return { verdict: r.verdict, reason: r.reason, at };
}

/** The reasons offered for a verdict. A false alarm is never "a real attack"; a right call is never "my own device". */
export function reasonsFor(v: Verdict): Reason[] {
  if (v === 'right') return ['real_attack', 'test_traffic', 'other'];
  if (v === 'wrong') return ['own_device', 'expected_service', 'test_traffic', 'other'];
  return ['other'];
}

export const verdictText = (v: Verdict) => text(VERDICTS, v);
export const reasonText = (r: Reason) => text(REASONS, r);

/** One line for a stored label. */
export function labelText(l: OwnerLabel): string {
  const what = l.verdict === 'right' ? 'right' : l.verdict === 'wrong' ? 'a false alarm' : 'not sure';
  return l.verdict === 'unsure' ? 'You marked this: not sure.' : `You marked this as ${what}: ${reasonText(l.reason).toLowerCase()}.`;
}
