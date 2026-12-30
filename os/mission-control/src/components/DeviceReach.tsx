// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * DeviceReach — "Where else did this device try to go?", under the network history of an incident or a detection (ADR 0089 D1, KN-5).
 *
 * One button. Nothing is asked before it is pressed. Then the whole walk of the device is read, part by part, from
 * `GET /api/graph/walk`, and shown as three lists of names. Read-only. The graph's number of a device can pass to another one after
 * a week of silence, so it comes from the answer that was just read and is not kept.
 */
import { type Component, For, Show, createEffect, createSignal, on } from 'solid-js';
import { fetchJson } from '../store/api';
import { STARTED_NOTE, WALK_PARTS, addressesText, nextPart, reachedFrom, type Reached } from '../store/graphExplain';

const SHOWN = 12;

const Names: Component<{ title: string; note: string; names: { name: string; inferred?: boolean }[] }> = (p) => {
  const [all, setAll] = createSignal(false);
  return (
    <Show when={p.names.length > 0}>
      <div data-reach={p.title}>
        <p style={{ margin: 'var(--hp-space-8) 0 0' }}><strong>{p.title}</strong> ({p.names.length})</p>
        <p class="pcard-note">{p.note}</p>
        <ul style={{ margin: 0, 'padding-left': 'var(--hp-space-16)', 'overflow-wrap': 'anywhere' }}>
          <For each={all() ? p.names : p.names.slice(0, SHOWN)}>{(n) => <li>{n.name}{n.inferred ? <span class="l0-muted"> (probably)</span> : ''}</li>}</For>
        </ul>
        <Show when={p.names.length > SHOWN && !all()}><button class="hp-btn" onClick={() => setAll(true)}>Show all {p.names.length}</button></Show>
      </div>
    </Show>
  );
};

const DeviceReach: Component<{ device: number }> = (p) => {
  const [data, setData] = createSignal<Reached | null>(null);
  const [state, setState] = createSignal<'closed' | 'asking' | 'done' | 'error'>('closed');
  let turn = 0;
  createEffect(on(() => p.device, () => { turn += 1; setData(null); setState('closed'); }));

  const ask = async () => {
    const mine = ++turn;
    setState('asking');
    const parts: unknown[] = [];
    try {
      for (let from: number | null = 0; from !== null && parts.length < WALK_PARTS;) {
        const part: unknown = await fetchJson<unknown>(`/api/graph/walk?dev=${p.device}&from=${from}`);
        if (mine !== turn) return;
        parts.push(part);
        from = nextPart(part, from);
      }
    } catch { parts.push(null); }   // what came before it still counts; the picture says that it is not whole
    if (mine !== turn) return;
    const r = reachedFrom(parts);
    setData(r && parts.includes(null) ? { ...r, complete: false } : r);
    setState(r ? 'done' : 'error');
  };

  return (
    <div data-device-reach>
      <Show when={state() !== 'done'}>
        <button class="hp-btn" disabled={state() === 'asking'} onClick={() => void ask()}>{state() === 'asking' ? 'Asking the device…' : 'Where else did this device try to go?'}</button>
      </Show>
      <Show when={state() === 'error'}><p class="pcard-note" role="status">The device did not answer. Press the button to try again.</p></Show>
      <Show when={state() === 'done' && data()}>{(_) => (
        <div role="status">
          <p class="l0-label">Where else this device tried to go</p>
          <p style={{ margin: 0 }}>{addressesText(data()!)}</p>
          <Show when={data()!.addresses > 0}><p class="pcard-note">{STARTED_NOTE}</p></Show>
          <Names title="Asked for and tried" note="It asked for a name in this domain and started a connection to an address of the domain." names={data()!.reached} />
          <Names title="Tried without asking" note="It started a connection to an address of this domain, and no question from it for a name in the domain is held. The domain can come from another device's question." names={data()!.notAsked} />
          <Names title="Only asked for" note="It asked for a name in this domain, and no connection to it is held." names={data()!.onlyAsked.map((name) => ({ name }))} />
          <Show when={!data()!.complete}><p class="pcard-note">The device did not give everything it holds, so names can be missing here.</p></Show>
        </div>
      )}</Show>
    </div>
  );
};

export default DeviceReach;
