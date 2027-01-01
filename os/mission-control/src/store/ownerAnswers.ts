// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * ownerAnswers — the owner's answers to "Was this right?", counted for each rule and as a file (ADR 0089 D6: answers leave the
 * device "only by an export the owner starts").
 *
 * Made from the two lists that carry a stored answer, `/api/detections` and `/api/incidents`. The device keeps an answer longer
 * than it lists the detection, and then cannot say which rule it was about, so only answers about what is still listed are here.
 * **The file holds no address and no device's name:** an incident's title names its source, and that part is cut off.
 */
import type { DetectionRow, IncidentRow } from './api';
import { csvCell } from './csv.ts';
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
}
export interface RuleCount { rule: number; what: string; right: number; wrong: number; unsure: number }

/** An incident's title up to its source. Empty when the source stands anywhere else in it: then no part is known to be safe. */
function incidentText(i: IncidentRow): string {
  const at = i.device_ip ? i.title.lastIndexOf(` from ${i.device_ip}`) : -1;
  const text = at < 0 ? '' : i.title.slice(0, at);
  return text.includes(i.device_ip) ? '' : text;
}
const labelOf = (row: unknown) => parseLabel((row as { label?: unknown }).label);

/** Newest first within detections, then incidents, as the device lists them. */
export function answersOf(detections: DetectionRow[], incidents: IncidentRow[]): Answer[] {
  return [
    ...detections.flatMap((d): Answer[] => {
      const label = labelOf(d);
      return label ? [{ about: 'detection', rule: d.rule_id, what: parseRuleMsg(d.rule_msg).text, severity: d.severity, confidence: d.confidence, seen: d.ts, label }] : [];
    }),
    ...incidents.flatMap((i): Answer[] => {
      const label = labelOf(i);
      return label ? [{ about: 'incident', rule: null, what: incidentText(i), severity: null, confidence: null, seen: i.ts, label }] : [];
    }),
  ];
}

/** The answers about detections, for each rule. The rule with the most false alarms first, then the one with the most answers. */
export function byRule(answers: Answer[]): RuleCount[] {
  const rules = new Map<number, RuleCount>();
  for (const a of answers) {
    if (a.rule === null) continue;
    const r = rules.get(a.rule) ?? { rule: a.rule, what: a.what, right: 0, wrong: 0, unsure: 0 };
    r[a.label.verdict] += 1;
    rules.set(a.rule, r);
  }
  const all = (r: RuleCount) => r.right + r.wrong + r.unsure;
  return [...rules.values()].sort((a, b) => b.wrong - a.wrong || all(b) - all(a) || a.rule - b.rule);
}

/** The file. A time from before the clock was set stays empty. */
export function answersCsv(answers: Answer[]): string {
  const utc = (s: number) => (isUnsynced(s) ? '' : new Date(s * 1000).toISOString());
  const lines = answers.map((a) => [
    a.about, a.rule === null ? '' : String(a.rule), a.what, a.severity === null ? '' : String(a.severity), a.confidence === null ? '' : String(a.confidence),
    verdictText(a.label.verdict), reasonText(a.label.reason), utc(a.seen), utc(a.label.at),
  ].map(csvCell).join(','));
  return ['about,rule,what,severity (1 is the highest),confidence,your answer,your reason,seen (UTC),answered (UTC)', ...lines].join('\n') + '\n';
}
