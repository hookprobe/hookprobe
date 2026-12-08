/**
 * deviceAnswer — the pure logic behind the "Explained on this device" card of the incident view.
 *
 * The device's harness ends every explanation or investigation job with one JSON object
 * (`os/conductor/conductor-core/src/view.rs`, ADR 0071 C4). It has the planner contract's fields
 * (`answer`, `explanation`, `change`, `warnings`) and typed extras (`outcome`, `verdict`,
 * `model_verdict`, `decided_by`, `status`, `severity`, `next_step`, `evidence`, `entities`, `steps`).
 * This module reads that object defensively and says, for the page, which words are a model's and
 * which are the device's.
 *
 * The rule the page keeps: a model never decides. A verdict is shown as the device's only when
 * `decided_by` is `rule`; a model's own reading is shown as the model's, beside it.
 *
 * No Solid, no fetch, no DOM, so `node --test` covers it (tests/unit/deviceAnswer.test.ts) against
 * objects the harness itself wrote (tests/unit/fixtures/device-answer, kept equal to the harness by
 * `os/conductor/conductor-mock/tests/ui_fixtures.rs`).
 */

export type Outcome = 'verified' | 'rejected' | 'refused' | 'aborted' | 'investigated' | 'unknown';

export interface DeviceAnswer {
  answer: string;
  why: string;
  /** 0..100. 0 when no model text is shown. */
  confidence: number;
  /** `heqk-engine::<16 hex>` or "none (answered by the device)". */
  model: string;
  warnings: string[];
  outcome: Outcome;
  verdict: string | null;
  modelVerdict: string | null;
  decidedBy: 'rule' | 'nobody';
  status: string | null;
  severity: string | null;
  nextStep: string | null;
  /** Evidence ids the answer cites (`F1`, `F2`). */
  evidence: string[];
  /** Aliases the answer is about (`H1`, `R2`, `D1`). */
  entities: string[];
  /** One line per model call of an investigation. */
  steps: string[];
}

const obj = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const str = (v: unknown): string => (typeof v === 'string' ? v : '');
const strOrNull = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);
const strings = (v: unknown, max: number): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.length > 0).slice(0, max) : []);

const OUTCOMES: Outcome[] = ['verified', 'rejected', 'refused', 'aborted', 'investigated'];
/** The prefix of `explanation.model` when a model on this device answered (`view::MODEL_PREFIX`). */
export const MODEL_PREFIX = 'heqk-engine::';

/**
 * Read the harness's object. Returns null when it is not one (no `answer` text and no `outcome`):
 * the page then says the device sent nothing it can show, never a guess.
 */
export function parseDeviceAnswer(raw: unknown): DeviceAnswer | null {
  const r = obj(raw);
  const answer = str(r.answer);
  const outcome = OUTCOMES.find((o) => o === r.outcome) ?? 'unknown';
  if (!answer && outcome === 'unknown') return null;
  const ex = obj(r.explanation);
  const c = typeof ex.confidence === 'number' && Number.isFinite(ex.confidence) ? ex.confidence : 0;
  return {
    answer,
    why: str(ex.why),
    confidence: Math.max(0, Math.min(100, Math.round(c))),
    model: str(ex.model),
    warnings: strings(r.warnings, 16),
    outcome,
    verdict: strOrNull(r.verdict),
    modelVerdict: strOrNull(r.model_verdict),
    decidedBy: r.decided_by === 'rule' ? 'rule' : 'nobody',
    status: strOrNull(r.status),
    severity: strOrNull(r.severity),
    nextStep: strOrNull(r.next_step),
    evidence: strings(r.evidence, 32).filter((e) => /^F\d{1,5}$/.test(e)),
    entities: strings(r.entities, 32).filter((e) => /^[A-Z]\d{1,7}$/.test(e)),
    steps: strings(r.steps, 16),
  };
}

/**
 * Is `answer` a model's text? The harness shows a model's summary only for a verified job whose
 * status is not `rejected`, and only then does it send a severity. Everything else in `answer` is a
 * fixed sentence of the device.
 */
export function isModelText(a: DeviceAnswer): boolean {
  return a.outcome === 'verified' && a.status !== 'rejected' && a.severity !== null && a.model.startsWith(MODEL_PREFIX);
}

const VERDICT_TEXT: Record<string, string> = {
  benign: 'Looks harmless',
  suspicious: 'Suspicious',
  malicious: 'Malicious',
  insufficient_evidence: 'Not enough evidence',
};
const NEXT_TEXT: Record<string, string> = {
  observe: 'Keep watching',
  investigate: 'Look into it',
  harden: 'Tighten the device’s settings',
  isolate_review: 'Review whether to isolate the device',
};

export function verdictText(v: string | null): string {
  return v ? VERDICT_TEXT[v] ?? v.replace(/_/g, ' ') : 'No verdict';
}

export interface Step {
  /** The model call, counted from 1. */
  call: number;
  /** True when the model had already seen a tool's result. */
  afterResult: boolean;
  /** What happened, in the device's words (`lookup_reputation R1 → ran → finding clears → …`). */
  text: string;
}

/** `call 2 after-result: no check asked -> stop: nothing more asked` → its parts. */
export function parseStep(line: string): Step | null {
  const m = /^call (\d{1,2})( after-result)?: (.+)$/.exec(line);
  if (!m) return null;
  return { call: Number(m[1]), afterResult: !!m[2], text: m[3].replace(/ -> /g, ' → ') };
}

export interface AnswerView {
  /** Card heading: who is speaking. */
  speaker: 'model' | 'device';
  /** One line above the text. */
  heading: string;
  /** The main text. */
  text: string;
  /** Short label for the verdict, and whose it is. */
  verdict: string;
  verdictBy: string;
  /** Label / value rows under the text. */
  rows: [string, string][];
  warnings: string[];
  steps: Step[];
  /** The line that says who decided, always present. */
  decided: string;
}

/** Everything the card shows, from one parsed object. */
export function answerView(a: DeviceAnswer): AnswerView {
  const model = isModelText(a);
  const modelId = a.model.startsWith(MODEL_PREFIX) ? a.model.slice(MODEL_PREFIX.length) : '';
  const rows: [string, string][] = [];
  if (a.verdict) rows.push(['Verdict', `${verdictText(a.verdict)} · the device's rule`]);
  if (a.modelVerdict && a.modelVerdict !== a.verdict) rows.push(["The model's reading", `${verdictText(a.modelVerdict)} · not a decision`]);
  if (a.severity) rows.push(['Severity', a.severity]);
  if (a.nextStep) rows.push(['Suggested next step', NEXT_TEXT[a.nextStep] ?? a.nextStep]);
  if (model) rows.push(["The model's confidence", `${a.confidence}%`]);
  if (a.evidence.length) rows.push(['Evidence cited', a.evidence.join(', ')]);
  if (a.entities.length) rows.push(['About', a.entities.join(', ')]);
  if (a.status && a.status !== 'valid') rows.push(['Check of the answer', a.status]);
  if (modelId) rows.push(['Model', `on this device · ${modelId}`]);

  const HEAD: Record<Outcome, string> = {
    verified: model ? 'In the model’s words, checked by the device' : 'The model answered, and the answer is not shown',
    rejected: 'The answer was discarded',
    refused: 'No model was asked',
    aborted: 'The job did not finish',
    investigated: 'A second look by the model',
    unknown: 'The device ended the job',
  };
  const decided =
    a.decidedBy === 'rule'
      ? 'Decided by a rule of this device. A model explains; it never decides.'
      : a.outcome === 'investigated'
        ? 'Nothing was decided here: this is what the model asked the device to check, and what came of it.'
        : model || a.modelVerdict
          ? 'No rule of this device has a verdict for this alert. What you read is the model’s reading, not a decision.'
          : 'Nothing was decided by a model.';
  return {
    speaker: model ? 'model' : 'device',
    heading: HEAD[a.outcome],
    text: a.answer || a.why,
    verdict: a.verdict ? verdictText(a.verdict) : a.modelVerdict ? verdictText(a.modelVerdict) : 'No verdict',
    verdictBy: a.verdict ? 'rule' : a.modelVerdict ? 'model' : 'nobody',
    rows,
    warnings: a.warnings,
    steps: a.steps.map(parseStep).filter((s): s is Step => s !== null),
    decided,
  };
}

/** A reply that says the job is still running on the device (`{ "pending": true }`, nothing else needed). */
export function isPending(raw: unknown): boolean {
  return obj(raw).pending === true;
}

/** How often the page asks again while a job runs, and for how long (the device's call ceiling is 15 minutes). */
export const POLL_MS = 3000;
export const POLL_MAX_MS = 16 * 60 * 1000;

/** What the card says when the device cannot run the job at all, from the status call. */
export function notReadyText(message: string | undefined): string {
  return message && message.trim() ? message.trim() : 'This device build does not explain incidents with a model yet. The rules above still decide and still protect.';
}
