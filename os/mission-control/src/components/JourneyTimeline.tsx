// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/** JourneyTimeline — the steps in time order, with playback. The picture follows it, and it follows the picture. */
import { type Component, For, Show, createMemo } from 'solid-js';
import { EVIDENCE, SPEEDS, stamp, wayOf, type Journey, type Play, type Step } from '../store/journey';
import Icon from './Icon';

interface Props {
  j: Journey;
  play: Play;
  lit: ReadonlySet<string>;
  onAt: (i: number) => void;
  onPlay: (dir: 1 | -1) => void;
  onPause: () => void;
  onSpeed: (s: number) => void;
}

const JourneyTimeline: Component<Props> = (p) => {
  const ids = createMemo(() => p.j.steps.map((s) => s.id));
  const byId = createMemo(() => new Map<string, [Step, number]>(p.j.steps.map((s, i) => [s.id, [s, i]])));
  const name = (id: string) => p.j.nodes.find((n) => n.id === id)?.title ?? id;
  const n = () => p.j.steps.length;
  const since = (ts: number) => (p.j.firstSeen === null || ts === p.j.firstSeen ? '' : `+${(ts - p.j.firstSeen).toFixed(3)} s`);

  return (
    <section class="pcard" aria-label="Timeline">
      <p class="l0-label">Timeline</p>
      <div class="jt-tools" role="group" aria-label="Playback">
        {/* The same buttons stay in place, so the keyboard keeps its place too. At an end they do nothing and say so. */}
        <button class="hp-btn" onClick={() => p.onAt(p.play.at - 1)} aria-disabled={p.play.at < 0}>Step back</button>
        <button class="hp-btn" onClick={() => (p.play.playing ? p.onPause() : p.onPlay(1))} disabled={!n()}>{p.play.playing ? 'Pause' : 'Play'}</button>
        <button class="hp-btn" onClick={() => p.onAt(p.play.at + 1)} aria-disabled={p.play.at >= n() - 1}>Step on</button>
        <button class="hp-btn jt-quiet jt-far" onClick={() => p.onPlay(-1)} disabled={!n()}>Play back</button>
        <label class="jt-speed">Speed
          <select value={String(p.play.speed)} onChange={(e) => p.onSpeed(Number(e.currentTarget.value))}>
            <For each={SPEEDS}>{(s) => <option value={String(s)}>{s}×</option>}</For>
          </select>
        </label>
      </div>
      <div class="jt-range">
        <span>{p.play.at < 0 ? `Before the first of ${n()} steps` : `Step ${p.play.at + 1} of ${n()}`}</span>
        <div class="jt-ends">
          <button class="hp-btn jt-quiet" onClick={() => p.onAt(0)} disabled={!n()}>First</button>
          <input type="range" min={-1} max={n() - 1} step={1} value={p.play.at} aria-label="Step on the timeline" onInput={(e) => p.onAt(Number(e.currentTarget.value))} />
          <button class="hp-btn jt-quiet" onClick={() => p.onAt(n() - 1)} disabled={!n()}>Last</button>
        </div>
      </div>
      <ol class="jt-list">
        <For each={ids()}>{(id) => {
          const s = () => byId().get(id)?.[0];
          const i = () => byId().get(id)?.[1] ?? 0;
          return (
            <Show when={s()}>{(x) => (
              <li>
                <button class="jt-row" classList={{ 'jt-row--off': i() > p.play.at || !p.lit.has(id) }} aria-current={i() === p.play.at ? 'step' : undefined} onClick={() => p.onAt(i())}>
                  <span class="jt-time">{x().ts === null ? 'No time' : stamp(x().ts!, p.j.firstSeen ?? undefined)}<Show when={x().ts !== null && since(x().ts!)}><small>{since(x().ts!)}</small></Show></span>
                  <span class="jt-what"><b>{x().verb}</b> {name(x().from)} → {name(x().to)}<small>{wayOf(x())} · {x().evidence === 'unknown' ? 'no record' : `source: ${x().source}`}</small></span>
                  <span class="jt-class"><Icon name={EVIDENCE[x().evidence].icon} inline /> {EVIDENCE[x().evidence].word}</span>
                </button>
              </li>
            )}</Show>
          );
        }}</For>
      </ol>
      <Show when={p.j.duplicates || p.j.late}>
        <p class="pcard-note">{[p.j.duplicates ? `${p.j.duplicates} repeated record${p.j.duplicates > 1 ? 's' : ''} counted once` : '', p.j.late ? `${p.j.late} late record${p.j.late > 1 ? 's' : ''} put in time order` : ''].filter(Boolean).join(' · ')}.</p>
      </Show>
    </section>
  );
};

export default JourneyTimeline;
