// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * ownerAnswers — the owner's answers to "Was this right?", counted for each rule and as a file (ADR 0089 D6: answers leave the
 * device "only by an export the owner starts").
 *
 * Made from the two lists that carry a stored answer, `/api/detections` and `/api/incidents`, and from `/api/graph/answers`: the
 * newest answers that the device keeps across restarts, each with its rule, also when the detection is no longer listed.
 * **The file holds no address and no device's name:** an incident's title names its source, and that part is cut off.
 */
import type { DetectionRow, IncidentRow } from './api';
import { csvFile } from './csv.ts';
import { parseRuleMsg } from './explain.ts';
import { parseLabel, reasonText, verdictText, type OwnerLabel } from './ownerLabel.ts';
import { isUnsynced } from './timing.ts';

export interface Answer {
  about: 'detection' | 'incident';
  /** The rule's number, or null for an incident: it can hold several rules. */
  rule: number | null;
  what: string;
  severity: number | null;
  confidence: number | null;
  /** When the device saw it, in its seconds. */
  seen: number;
  label: OwnerLabel;
  /** The answer's time as the device sent it, also when that is no time of day. Only to find the same answer in two lists. */
  stamp: number;
}
export interface RuleCount { rule: number; what: string; right: number; wrong: number; unsure: number }

/** An incident's title up to its source. Empty when the source stands anywhere else in it: then no part is known to be safe. */
function incidentText(i: IncidentRow): string {
  const at = i.device_ip ? i.title.lastIndexOf(` from ${i.device_ip}`) : -1;
  const text = at < 0 ? '' : i.title.slice(0, at);
  return text.includes(i.device_ip) ? '' : text;
}
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const stampOf = (raw: unknown) => num((raw as { at?: unknown }).at) ?? 0;
const labelOf = (row: unknown) => {
  const raw = (row as { label?: unknown }).label, label = parseLabel(raw);
  return label && { label, stamp: stampOf(raw) };
};

/** heqk's rules are numbered from here in `/api/detections` (HEQK_RULE_BAND, rulecat.rs). `/api/graph/answers` gives the number without it. */
const RULE_BAND = 1_200_000;

/** One row of `/api/graph/answers`, or null when it is not one. `what` and `severity` are the rule's; a device that does not send them leaves
 *  the number only, unless a listed detection has the same rule. */
function keptAnswer(raw: unknown): Answer | null {
  const r = (raw ?? {}) as Record<string, unknown>, label = parseLabel(raw);
  if (!label || (r.about !== 'detection' && r.about !== 'incident')) return null;
  const about = r.about, rule = about === 'detection' ? num(r.rule) : null;
  return {
    about, rule: rule === null ? null : rule < RULE_BAND ? RULE_BAND + rule : rule, what: about === 'detection' && typeof r.what === 'string' ? parseRuleMsg(r.what).text : '',
    severity: about === 'detection' ? num(r.severity) : null, confidence: null, seen: num(r.seen) ?? 0, label, stamp: stampOf(raw),
  };
}

/** Is it one answer, seen in two lists? The owner's second, and the same words; then the rule and its second, where the device knows them.
 *  A detection that was read back after a restart can be some milliseconds off, so into the next second. */
const same = (listed: Answer, kept: Answer) => listed.about === kept.about && listed.stamp === kept.stamp
  && listed.label.verdict === kept.label.verdict && listed.label.reason === kept.label.reason
  && (kept.rule === null || (listed.rule === kept.rule && Math.abs(Math.floor(listed.seen) - kept.seen) <= 1));

/** The listed answers, then those of `kept` (`/api/graph/answers`, newest first) that are about nothing listed any more. Each counts once. */
export function allAnswers(detections: DetectionRow[], incidents: IncidentRow[], kept: unknown[] = []): Answer[] {
  const listed = answersOf(detections, incidents);
  const ids = new Set(detections.filter((d) => labelOf(d)).map((d) => d.id));
  const names = new Map(detections.map((d) => [d.rule_id, parseRuleMsg(d.rule_msg).text]));
  const open = [...listed];
  const older = kept.flatMap((raw): Answer[] => {
    const k = keptAnswer(raw);
    if (!k) return [];
    const id = (raw as { id?: unknown }).id;
    if (k.about === 'detection' && id !== undefined) {
      // the device says which detection it is about; null: it is not listed any more
      if (ids.has(String(id))) return [];
    } else {
      const at = open.findIndex((l) => same(l, k));
      if (at >= 0) { open.splice(at, 1); return []; }
    }
    return [{ ...k, what: k.what || (k.rule !== null && names.get(k.rule)) || '' }];
  });
  return [...listed, ...older];
}

/** Newest first within detections, then incidents, as the device lists them. */
export function answersOf(detections: DetectionRow[], incidents: IncidentRow[]): Answer[] {
  return [
    ...detections.flatMap((d): Answer[] => {
      const label = labelOf(d);
      return label ? [{ about: 'detection', rule: d.rule_id, what: parseRuleMsg(d.rule_msg).text, severity: d.severity, confidence: d.confidence, seen: d.ts, ...label }] : [];
    }),
    ...incidents.flatMap((i): Answer[] => {
      const label = labelOf(i);
      return label ? [{ about: 'incident', rule: null, what: incidentText(i), severity: null, confidence: null, seen: i.ts, ...label }] : [];
    }),
  ];
}

/** The answers about detections, for each rule. The rule with the most false alarms first, then the one with the most answers. */
export function byRule(answers: Answer[]): RuleCount[] {
  const rules = new Map<number, RuleCount>();
  for (const a of answers) {
    if (a.rule === null) continue;
    const r = rules.get(a.rule) ?? { rule: a.rule, what: a.what, right: 0, wrong: 0, unsure: 0 };
    r.what ||= a.what;
    r[a.label.verdict] += 1;
    rules.set(a.rule, r);
  }
  const all = (r: RuleCount) => r.right + r.wrong + r.unsure;
  return [...rules.values()].sort((a, b) => b.wrong - a.wrong || all(b) - all(a) || a.rule - b.rule);
}

/** The file. A time from before the clock was set stays empty. */
export function answersCsv(answers: Answer[]): string {
  const utc = (s: number) => (isUnsynced(s) ? '' : new Date(s * 1000).toISOString());
  return csvFile(['about', 'rule', 'what', 'severity (1 is the highest)', 'confidence', 'your answer', 'your reason', 'seen (UTC)', 'answered (UTC)'], answers.map((a) => [
    a.about, a.rule === null ? '' : String(a.rule), a.what, a.severity === null ? '' : String(a.severity), a.confidence === null ? '' : String(a.confidence),
    verdictText(a.label.verdict), reasonText(a.label.reason), utc(a.seen), utc(a.label.at),
  ]));
}
