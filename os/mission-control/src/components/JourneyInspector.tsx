// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/** JourneyInspector — what is known about the selected box or step, how, and from which records. */
import { type Component, For, Index, Show, createMemo } from 'solid-js';
import { EVIDENCE, KIND_TEXT, seenAt, stamp, wayOf, type Journey, type ShownNode, type Step } from '../store/journey';
import type { Pick } from './JourneyCanvas';
import JourneyLinked from './JourneyLinked';
import Icon from './Icon';

interface Props {
  j: Journey;
  /** Boxes and steps as drawn, with folded groups as one box. */
  nodes: ShownNode[];
  steps: Step[];
  selected: Pick;
  way: 'up' | 'down' | null;
  onWay: (w: 'up' | 'down' | null) => void;
  onSameDestination?: () => void;
  nameOf: (ip: string) => string;
  /** An address whose links can be those of an earlier holder of it (store/journey.ts, `linkedEarlier`). */
  unsure: (ip: string) => boolean;
  onDevice: (ip: string) => void;
  live: boolean;
  /** Playback runs: do not read every step out. */
  quiet: boolean;
}

const JourneyInspector: Component<Props> = (p) => {
  const node = () => (p.selected?.type === 'node' ? p.nodes.find((n) => n.id === p.selected!.id) : undefined);
  const step = () => (p.selected?.type === 'step' ? p.j.steps.find((s) => s.id === p.selected!.id) : undefined);
  const name = (id: string) => p.j.nodes.find((n) => n.id === id)?.title ?? id;
  const into = () => p.steps.filter((s) => s.to === node()?.id);
  const before = () => p.steps.some((s) => !s.back && s.to === node()?.id);
  const after = () => p.steps.some((s) => !s.back && s.from === node()?.id);
  const when = createMemo(() => seenAt(p.steps, node()?.id ?? ''));
  /** One short line for a screen reader. The panel itself changes with every poll and every playback step. */
  const said = createMemo(() => {
    const n = node(), s = step();
    return p.quiet ? '' : n ? `Details: ${n.title}` : s ? `Details: ${name(s.from)} ${s.verb} ${name(s.to)}. ${EVIDENCE[s.evidence].word}.` : '';
  });

  return (
    <section class="pcard ji" aria-label="Details">
      <p class="sr-only" role="status">{said()}</p>
      <Show when={node()}>{(n) => (
        <>
          <p class="l0-label">{KIND_TEXT[n().kind]}</p>
          <h2 class="ji-title">{n().title}</h2>
          <Index each={n().facts ?? []}>{(f) => <span class="prow"><span>{f()[0]}</span><span>{f()[1]}</span></span>}</Index>
          <span class="prow"><span>First recorded</span><span>{when().first === null ? 'No time reported' : stamp(when().first!)}</span></span>
          <Show when={when().last !== when().first}><span class="prow"><span>Last recorded</span><span>{stamp(when().last!)}</span></span></Show>
          <span class="prow"><span>Records</span><span class="ji-ids">{when().records.join(', ') || 'None'}</span></span>
          <Index each={into()}>{(s) => <p class="ji-why"><b><Icon name={EVIDENCE[s().evidence].icon} inline /> {EVIDENCE[s().evidence].word}:</b> {s().why}</p>}</Index>
          <Show when={before() || after()}>
            <div class="l0-chips" role="group" aria-label="Show part of the path">
              <Show when={before()}><button class="l0-chip" classList={{ 'is-on': p.way === 'up' }} aria-pressed={p.way === 'up'} onClick={() => p.onWay(p.way === 'up' ? null : 'up')}>What came before</button></Show>
              <Show when={after()}><button class="l0-chip" classList={{ 'is-on': p.way === 'down' }} aria-pressed={p.way === 'down'} onClick={() => p.onWay(p.way === 'down' ? null : 'down')}>What came after</button></Show>
            </div>
          </Show>
          <Show when={(n().kind === 'destination' || n().stop || n().id === 'after') && p.onSameDestination}><button class="hp-btn" onClick={() => p.onSameDestination!()}>Other traffic to this address</button></Show>
          {/* Keyed: another address starts afresh, a live update of the same one does not. */}
          <Show when={p.live && n().graphId} keyed>{(start) => <JourneyLinked start={start} nameOf={p.nameOf} unsure={p.unsure} onDevice={p.onDevice} />}</Show>
        </>
      )}</Show>

      <Show when={step()}>{(s) => (
        <>
          <p class="l0-label">Step: {s().verb}</p>
          <h2 class="ji-title">{name(s().from)} → {name(s().to)}</h2>
          <p class="ji-class"><b><Icon name={EVIDENCE[s().evidence].icon} inline /> {EVIDENCE[s().evidence].word}</b> {EVIDENCE[s().evidence].line}</p>
          <span class="prow"><span>Direction</span><span>{wayOf(s())}</span></span>
          <span class="prow"><span>Time</span><span>{s().ts === null ? 'Not reported' : stamp(s().ts!)}</span></span>
          <span class="prow"><span>Confidence</span><span>{s().confidence === null ? 'Not reported' : `${Math.round(s().confidence! * 100)}%`}</span></span>
          <span class="prow"><span>Recorded by</span><span>{s().source}</span></span>
          <span class="prow"><span>Records</span><span class="ji-ids">{s().evidence === 'unknown' ? 'None' : s().records.join(', ')}</span></span>
          <p class="l0-label">Why this step is drawn</p>
          <p class="ji-why">{s().why}</p>
          <Show when={s().weaker.length > 0}>
            <p class="l0-label">Earlier, weaker records</p>
            <For each={s().weaker}>{(w) => <p class="ji-why"><Icon name={EVIDENCE[w.evidence].icon} inline /> {EVIDENCE[w.evidence].word}: {w.why}</p>}</For>
          </Show>
        </>
      )}</Show>

      <Show when={!node() && !step()}><p class="pcard-note">Select a box or a step to see how it is known.</p></Show>
    </section>
  );
};

export default JourneyInspector;
