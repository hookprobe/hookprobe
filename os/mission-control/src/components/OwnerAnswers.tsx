// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * OwnerAnswers — "Your answers": what the owner said to "Was this right?", for each rule, and as a file (ADR 0089 D6).
 *
 * A rule that is often wrong in this home should be seen. Nothing is read before the button is pressed, nothing is sent
 * anywhere, and no rule changes. Shown only where the device states `graph_labels`.
 */
import { type Component, For, Show, createSignal } from 'solid-js';
import { fetchJson, type DetectionsResponse, type IncidentsResponse } from '../store/api';
import { cap } from '../store/capabilities';
import { LABEL_CAP } from '../store/ownerLabel';
import { allAnswers, answersCsv, byRule, type Answer } from '../store/ownerAnswers';
import { download } from '../store/signing';

const OwnerAnswers: Component = () => {
  const [answers, setAnswers] = createSignal<Answer[]>([]);
  const [state, setState] = createSignal<'closed' | 'asking' | 'done' | 'error'>('closed');
  const [saved, setSaved] = createSignal('');
  /** The device gave the answers that it keeps across restarts, also those about what it no longer lists. */
  const [older, setOlder] = createSignal(false);

  const ask = async () => {
    setState('asking'); setSaved('');
    try {
      // all or nothing: a part of the answers would look like all of them. Only a device that does not know the third list (404) may leave it out.
      const [d, i, k] = await Promise.all([
        fetchJson<DetectionsResponse>('/api/detections?limit=500'), fetchJson<IncidentsResponse>('/api/incidents?limit=500'),
        fetchJson<{ kept?: string; answers?: unknown[] }>('/api/graph/answers').catch((e: unknown) => { if (String(e).includes('HTTP 404')) return null; throw e; }),
      ]);
      if (!Array.isArray(d.detections) || !Array.isArray(i.incidents) || (k && !Array.isArray(k.answers))) throw new Error('not the lists');
      setAnswers(allAnswers(d.detections, i.incidents, k?.answers));
      setOlder(!!k && k.kept !== 'until restart');
      setState('done');
    } catch { setState('error'); }
  };
  const save = () => {
    const name = `hookprobe-answers-${new Date().toISOString().slice(0, 10)}.csv`;
    download(name, answersCsv(answers()), 'text/csv');
    setSaved(`Saved as ${name}. Nothing was sent anywhere.`);
  };
  const incidents = () => answers().filter((a) => a.about === 'incident').length;

  return (
    <Show when={cap(LABEL_CAP).state === 'granted'}>
      <section class="pcard" aria-label="Your answers" data-owner-answers>
        <p class="l0-label">Your answers</p>
        <p class="l0-card-sub">What you said to "Was this right?", for each rule.</p>
        <Show when={state() === 'done' && answers().length > 0}>
          <Show when={byRule(answers()).length > 0}>
            <div class="l0-table-wrap"><table class="l0-table">
              <thead><tr><th scope="col">Rule</th><th scope="col">Right</th><th scope="col">False alarm</th><th scope="col">Not sure</th></tr></thead>
              <tbody><For each={byRule(answers())}>{(r) => (
                <tr><td>{r.what || 'Rule'}<span class="l0-muted"> · {r.rule}</span></td><For each={[r.right, r.wrong, r.unsure]}>{(n) => <td class="l0-num" style={{ 'font-weight': 400 }}>{n}</td>}</For></tr>
              )}</For></tbody>
            </table></div>
          </Show>
          <Show when={incidents() > 0}><p class="pcard-note">{incidents() === 1 ? 'One more answer is about an incident. It is' : `${incidents()} more answers are about incidents. They are`} in the file.</p></Show>
        </Show>
        <div role="status">
          <Show when={state() === 'done' && answers().length === 0}><p>{older() ? 'The device holds no answer that it can show here.' : 'No answer about a detection or an incident that the device still lists.'}</p></Show>
          <Show when={state() === 'done'}><p class="pcard-note">{older() ? 'Counted: what the device still lists, and your newest 64 answers. Older ones can be missing.' : 'Only what the device still lists is counted. It can hold older answers.'}</p></Show>
          <Show when={state() === 'error'}><p class="pcard-note">The device did not answer. Press the button to try again.</p></Show>
        </div>
        <div style={{ display: 'flex', 'flex-wrap': 'wrap', gap: 'var(--hp-space-8)' }}>
          <button class="hp-btn" disabled={state() === 'asking'} onClick={() => void ask()}>{state() === 'asking' ? 'Asking the device…' : state() === 'done' ? 'Read again' : 'Show your answers'}</button>
          <Show when={state() === 'done' && answers().length > 0}><button class="hp-btn" onClick={save}>Save as a file</button></Show>
        </div>
        <Show when={state() === 'done' && answers().length > 0}><p class="pcard-note">The file holds rules, answers and times. It holds no address and no device's name.</p></Show>
        <Show when={saved()}><p class="pcard-note" role="status">{saved()}</p></Show>
      </section>
    </Show>
  );
};

export default OwnerAnswers;
