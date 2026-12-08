/**
 * DeviceExplanation — "Explained on this device", a card of the incident view.
 *
 * The device's own model (ADR 0071) explains an incident when asked: `POST
 * /api/planner/incidents/:id/explain`. What comes back is the object the device's harness writes at
 * the end of the job (`store/deviceAnswer.ts`). This card shows it and keeps one thing visible at
 * all times: which words are a model's and which are the device's. A model never decides; the line
 * at the foot of the card says who did.
 *
 * States, each honest:
 *   checking    asking `/api/planner/status`
 *   not-ready   the device has no model that can run this (its own message is shown)
 *   unreachable the status call failed
 *   idle        ready, nothing asked yet
 *   asking      the job runs on the device (about a minute on a small board). The device may answer
 *               the request when the job is done, or at once with `{ "pending": true }`; the card then
 *               asks again every few seconds until the object is there
 *   answered    the harness's object, or a note that the reply was not one
 *   error       the device refused or failed, with its own message (busy with another incident, a
 *               request without the session's token); the button stays, to try again
 * In preview (no device) a labelled sample is shown, as everywhere else.
 */
import { type Component, For, Show, createSignal, onCleanup, onMount } from 'solid-js';
import { explainIncident, fetchExplanation, fetchPlannerStatus, PlannerApiError } from '../store/plannerApi';
import { answerView, isPending, notReadyText, parseDeviceAnswer, POLL_MAX_MS, POLL_MS, type DeviceAnswer } from '../store/deviceAnswer';

type Phase = 'checking' | 'not-ready' | 'unreachable' | 'idle' | 'asking' | 'answered' | 'error';

/** The preview answer: the camera story of the sample incident, in the shape the harness writes. */
export const SAMPLE_ANSWER: DeviceAnswer = {
  answer: 'The camera connected to a host on your threat-intelligence pack and then tried six other devices on your network within a few minutes.',
  why: "Verdict: suspicious (decided by the device's rule). Severity: high. Next step: investigate. Evidence: F1, F2.",
  confidence: 78,
  model: 'heqk-engine::sample',
  warnings: [],
  outcome: 'verified',
  verdict: 'suspicious',
  modelVerdict: 'suspicious',
  decidedBy: 'rule',
  status: 'valid',
  severity: 'high',
  nextStep: 'investigate',
  evidence: ['F1', 'F2'],
  entities: ['H1', 'R1'],
  steps: [],
};

export const DeviceExplanation: Component<{ incidentId: string | null; sample: boolean }> = (p) => {
  const [phase, setPhase] = createSignal<Phase>(p.sample ? 'answered' : 'checking');
  const [note, setNote] = createSignal('');
  const [answer, setAnswer] = createSignal<DeviceAnswer | null>(p.sample ? SAMPLE_ANSWER : null);

  onMount(async () => {
    if (p.sample) return;
    try {
      const s = await fetchPlannerStatus();
      if (s.configured) setPhase('idle');
      else { setNote(notReadyText(s.message)); setPhase('not-ready'); }
    } catch {
      setPhase('unreachable');
    }
  });

  let gone = false;
  onCleanup(() => { gone = true; });

  const ask = async () => {
    if (!p.incidentId || phase() === 'asking') return;
    setPhase('asking');
    try {
      let raw: unknown = await explainIncident(p.incidentId);
      const started = Date.now();
      while (isPending(raw)) {
        if (gone || Date.now() - started > POLL_MAX_MS) throw new Error('The device is still working on it. Open this incident again later.');
        await new Promise((r) => setTimeout(r, POLL_MS));
        if (gone) return;
        raw = await fetchExplanation(p.incidentId);
      }
      const a = parseDeviceAnswer(raw);
      setAnswer(a);
      setNote(a ? '' : 'The device replied, but not with an explanation this page can show.');
      setPhase('answered');
    } catch (e) {
      // "No model" takes the button away; anything else the device says (busy with another incident, a
      // refused request) is shown with a way to try again.
      if (e instanceof PlannerApiError && e.status === 503 && e.code === 'not_configured') { setNote(notReadyText(e.message)); setPhase('not-ready'); }
      else { setNote(e instanceof Error && e.message ? e.message : 'The device did not answer.'); setPhase('error'); }
    }
  };

  const v = () => (answer() ? answerView(answer()!) : null);

  return (
    <div class="pcard xp-wrap dx-card" aria-label="Explained on this device" data-phase={phase()}>
      <p class="l0-label">Explained on this device</p>

      <Show when={phase() === 'checking'}><p class="pcard-note">Checking whether this device can explain it…</p></Show>
      <Show when={phase() === 'not-ready'}><p class="pcard-note" role="status">{note()}</p></Show>
      <Show when={phase() === 'unreachable'}><p class="pcard-note" role="status">The device did not say whether it can explain incidents. The rules above still decide and still protect.</p></Show>
      <Show when={phase() === 'error'}><p class="pcard-note" role="alert">It could not be explained: {note()}</p></Show>

      <Show when={phase() === 'idle' || phase() === 'asking' || phase() === 'error'}>
        <p class="pcard-note">A model on this device reads the evidence of this incident and says in plain words what it shows. Nothing leaves the device. It explains; it does not decide or block.</p>
        <div>
          <button class="hp-btn" disabled={phase() === 'asking' || !p.incidentId} onClick={ask}>
            {phase() === 'asking' ? 'Explaining… about a minute' : phase() === 'error' ? 'Try again' : 'Explain this incident'}
          </button>
        </div>
      </Show>

      <Show when={phase() === 'answered'}>
        <Show when={v()} fallback={<p class="pcard-note" role="status">{note()}</p>}>
          <p class="dx-head">
            <span class={`dx-who dx-who--${v()!.speaker}`}>{v()!.speaker === 'model' ? 'Model' : 'Device'}</span>
            <span>{v()!.heading}</span>
          </p>
          <Show when={v()!.speaker === 'model'} fallback={<p class="dx-text">{v()!.text}</p>}>
            <blockquote class="dx-text dx-quote">{v()!.text}</blockquote>
          </Show>
          <For each={v()!.rows}>{([k, val]) => <span class="prow"><span>{k}</span><span>{val}</span></span>}</For>
          <Show when={v()!.steps.length > 0}>
            <p class="l0-label">What the model asked the device to check</p>
            <ol class="dx-steps">
              <For each={v()!.steps}>{(s) => <li><span class="xp-mono">{s.text}</span><Show when={s.afterResult}><span class="pcard-note"> after it saw a result</span></Show></li>}</For>
            </ol>
          </Show>
          <Show when={v()!.warnings.length > 0}>
            <ul class="dx-warn" aria-label="Warnings">
              <For each={v()!.warnings}>{(w) => <li>{w}</li>}</For>
            </ul>
          </Show>
          <p class="pcard-note">{v()!.decided}</p>
        </Show>
        <Show when={p.sample}><p class="pcard-note">Sample data: connect a device to have its own model explain an incident.</p></Show>
        <Show when={!p.sample}><div><button class="hp-btn" onClick={ask}>Explain again</button></div></Show>
      </Show>
    </div>
  );
};
