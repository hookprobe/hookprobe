// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * JourneyLinked — what the device's evidence graph links to one address or rule (store/graphWalk.ts). The operator goes on
 * through one chosen item at a time: one request for each choice, and none before the first.
 */
import { type Component, For, Show, createMemo, createSignal, onCleanup } from 'solid-js';
import { fetchJson } from '../store/api';
import { RELATION, WALK, beginWalk, openable, takeAnswer, tooFar, type Answer, type Walk } from '../store/graphWalk';

interface Props {
  /** `ip:<address>` or `rule:<number>` */
  start: string;
  nameOf: (ip: string) => string;
  /** The links of this address can be those of a device that had it before (store/journey.ts, `linkedEarlier`). */
  unsure: (ip: string) => boolean;
  onDevice: (ip: string) => void;
}

const JourneyLinked: Component<Props> = (p) => {
  const [walk, setWalk] = createSignal<Walk | null>(null);
  const [busy, setBusy] = createSignal(false);
  let here = true;
  let list: HTMLDivElement | undefined;
  onCleanup(() => { here = false; });

  const open = async (id: string) => {
    if (busy()) return;
    setBusy(true);
    let a: Answer | null | 'failed';
    try { a = await fetchJson<Answer>(`/api/evidence/graph?node=${encodeURIComponent(id)}`); }
    catch (e) { a = /HTTP 404/.test(String(e)) ? null : 'failed'; }
    if (!here) return;
    setWalk(takeAnswer(walk() ?? beginWalk(p.start), id, a)); setBusy(false);
    list?.lastElementChild?.scrollIntoView({ block: 'nearest' });
    // The button that was pressed is gone: the keyboard goes on in the list, unless it is already somewhere else.
    if (document.activeElement === document.body) list?.focus();
  };

  const label = (id: string) => (id.startsWith('ip:') ? p.nameOf(id.slice(3)) : walk()?.labels.get(id) || id);
  const next = createMemo(() => (walk() ? openable(walk()!).filter((id) => id !== walk()!.failed) : []));
  const others = createMemo(() => [...(walk()?.hops.keys() ?? [])].filter((id) => id.startsWith('ip:') && id !== p.start));
  /** Addresses shown without a name because a detection from them is older than the lease they have now. */
  const earlier = createMemo(() => [...(walk()?.hops.keys() ?? [])].filter((id) => id.startsWith('ip:') && p.unsure(id.slice(3))).map((id) => id.slice(3)));
  const limits = () => {
    const w = walk()!;
    return [
      tooFar(w) && `Links further than ${WALK.depth} away are not looked up.`,
      w.cut && `Only the first ${WALK.nodes} items are shown.`,
      w.opened.some((o) => o.full && o.told) && 'The device says that it cut a long list, so there is more than is shown.',
      w.opened.some((o) => o.full && !o.told) && 'The device cuts a long list without saying so, so there can be more.',
      ...earlier().map((ip) => `${ip}: the device that has this address now got it after the oldest detection from it, so these links can be another device's.`),
    ].filter(Boolean).join(' ');
  };

  return (
    <div class="jk">
      <Show when={walk()} fallback={<button class="hp-btn" disabled={busy()} onClick={() => void open(p.start)}>{busy() ? 'Reading the evidence graph…' : 'Show linked evidence'}</button>}>{(w) => (
        <>
          <p class="l0-label">Linked in the evidence graph</p>
          <Show when={w().hops.size > 1} fallback={
            <Show when={!w().failed}><p class="pcard-note" role="status">The evidence graph holds nothing for this {p.start.startsWith('rule:') ? 'rule' : 'address'} right now.</p></Show>
          }>
            <div class="jk-list" ref={list} tabindex="0" role="group" aria-label="Linked evidence, in the order you opened it">
              <For each={w().opened}>{(o) => (
                <div>
                  <p class="jk-hop">{o.id === p.start ? 'Linked directly' : `Through ${label(o.id)}`}</p>
                  <For each={o.links} fallback={<p class="jk-link">Nothing that is not listed above.</p>}>{(l) => <p class="jk-link"><b>{label(l.src)}</b> {RELATION[l.type] ?? l.type} <b>{label(l.dst)}</b></p>}</For>
                </div>
              )}</For>
            </div>
            <Show when={next().length > 0}>
              <p class="l0-label">See what else is linked to</p>
              <div class="l0-chips" data-next><For each={next()}>{(id) => <button class="l0-chip" disabled={busy()} onClick={() => void open(id)}>{label(id)}</button>}</For></div>
            </Show>
            <Show when={others().length > 0}>
              <p class="l0-label">Show the traffic of</p>
              <div class="l0-chips" data-traffic><For each={others()}>{(id) => <button class="l0-chip" onClick={() => p.onDevice(id.slice(3))}>{label(id)}</button>}</For></div>
            </Show>
            <p class="pcard-note">These links come from detections. The device does not report when each was made or how sure it is. The same rule on two devices does not mean that they talked to each other. {limits()}</p>
          </Show>
          <Show when={w().failed}>{(id) => (
            <>
              <p class="pcard-note" role="status">{id() === p.start ? 'Cannot read the evidence graph right now.' : `The device did not answer for ${label(id())}.`}</p>
              <button class="hp-btn" disabled={busy()} onClick={() => void open(id())}>Try again</button>
            </>
          )}</Show>
        </>
      )}</Show>
    </div>
  );
};

export default JourneyLinked;
