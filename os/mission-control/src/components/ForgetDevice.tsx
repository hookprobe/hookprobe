// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * ForgetDevice — "Erase its network history" in a device's drawer (ADR 0089 A6.4: the owner erases one person's or device's data).
 *
 * `POST /api/graph/forget` with the hardware address takes what the evidence graph holds about the device. It does not take detections, the
 * owner's answers to them, sign-ins or the DNS log, and the page says so before the button that does it. Two taps, because it cannot be undone.
 * Shown only where `/api/capabilities` states `graph_forget`.
 */
import { type Component, Show, createEffect, createSignal, on } from 'solid-js';
import { NoAnswer, post, whyFailed } from '../store/actions';
import { cap } from '../store/capabilities';

export const FORGET_CAP = 'graph_forget';
/** The device's word when the evidence graph has never seen this hardware address, or let go of it (`graphfeed.rs`, `forget`). */
const NOT_THERE = 'unknown device';

const ForgetDevice: Component<{ mac: string; name: string }> = (p) => {
  const [state, setState] = createSignal<'closed' | 'open' | 'busy'>('closed');
  const [said, setSaid] = createSignal('');
  let turn = 0;
  createEffect(on(() => p.mac, () => { turn += 1; setState('closed'); setSaid(''); }));

  const erase = async () => {
    const mine = turn;
    setState('busy'); setSaid('');
    let text: string;
    try {
      const a = await post<{ ok?: boolean; refused?: string }>('/api/graph/forget', { mac: p.mac });
      // only the device's own yes counts
      text = a.ok === true ? 'Erased. If the device is still on the network, its next connection starts a new history.'
        : a.refused === NOT_THERE ? 'Nothing to erase: no network history is held for this device.' : `Not erased: ${a.refused || 'the device gave no reason'}.`;
    } catch (e) {
      text = e instanceof NoAnswer ? 'The device did not answer, so it may or may not have erased the history. You can press the button again: erasing twice does no harm.' : whyFailed(e);
    }
    if (mine !== turn) return;   // another device is shown now
    setSaid(text); setState('closed');
  };

  return (
    <Show when={cap(FORGET_CAP).state === 'granted'}>
      <div data-forget-device>
        <p class="l0-label">Network history</p>
        <Show when={state() !== 'closed'} fallback={<button class="hp-btn" onClick={() => { setSaid(''); setState('open'); }}>Erase its network history</button>}>
          <p class="pcard-note">This erases where {p.name} connected and which names it asked for, for good. It does not erase detections, your answers to them, sign-ins or the DNS log.</p>
          <div style={{ display: 'flex', 'flex-wrap': 'wrap', gap: 'var(--hp-space-8)' }}>
            <button class="hp-btn" disabled={state() === 'busy'} onClick={() => void erase()}>{state() === 'busy' ? 'Erasing…' : 'Erase for good'}</button>
            <button class="hp-btn" disabled={state() === 'busy'} onClick={() => setState('closed')}>Cancel</button>
          </div>
        </Show>
        <Show when={said()}><p class="pcard-note" role="status">{said()}</p></Show>
      </div>
    </Show>
  );
};

export default ForgetDevice;
