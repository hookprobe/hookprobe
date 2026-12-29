// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * NetworkHistory — "What this device did with that address" on the incident view and in a detection's trace (ADR 0089 A4).
 *
 * For the newest detections it is given (at most three, one card row per distinct address) it asks the
 * device what its evidence graph holds: the connections, the names the address was reached under and
 * how each is known, and how many other devices talk to the same address. Read-only. Rendered only
 * where the device states `graph_explain`.
 */
import { type Component, For, Show, createEffect, createSignal } from 'solid-js';
import { cap } from '../store/capabilities';
import { fetchJson } from '../store/api';
import { EXPLAIN_CAP, connectionText, nameText, othersText, parseExplain, sequencesToAsk, type NetworkHistory as History } from '../store/graphExplain';

const NetworkHistory: Component<{ related: string[] }> = (p) => {
  const [rows, setRows] = createSignal<History[]>([]);
  const [state, setState] = createSignal<'idle' | 'loading' | 'done' | 'error'>('idle');
  const granted = () => cap(EXPLAIN_CAP).state === 'granted';
  let asked = '';

  createEffect(() => {
    const seqs = sequencesToAsk(p.related);
    const key = seqs.join(',');
    if (!granted() || !seqs.length || key === asked) return;
    asked = key;
    setState('loading');
    void Promise.allSettled(seqs.map((n) => fetchJson<unknown>(`/api/graph/explain?det=${n}`))).then((res) => {
      if (key !== asked) return;
      const out: History[] = [];
      for (const r of res) {
        const h = r.status === 'fulfilled' ? parseExplain(r.value) : null;
        if (h && !out.some((o) => o.address === h.address)) out.push(h);
      }
      setRows(out);
      setState(res.every((r) => r.status === 'rejected') ? 'error' : 'done');
    });
  });

  return (
    <Show when={granted() && sequencesToAsk(p.related).length > 0}>
      <div class="pcard" data-network-history>
        <p class="l0-label">Network history</p>
        <Show when={state() === 'loading'}><p class="pcard-note">Asking the device…</p></Show>
        <Show when={state() === 'error'}><p class="pcard-note">The device did not answer.</p></Show>
        <Show when={state() === 'done' && rows().length === 0}><p class="pcard-note">These detections have no destination address to look up.</p></Show>
        <For each={rows()}>{(h) => (
          <div data-address={h.address}>
            <p style={{ margin: '0 0 4px' }}><strong>{h.address}</strong></p>
            <Show when={h.connections.length + h.names.length > 0} fallback={<p class="pcard-note">{h.note || 'Nothing is held about this device and this address.'}</p>}>
              <For each={h.connections}>{(c) => <p data-row style={{ margin: '0 0 var(--hp-space-8)' }}>This device connected: {connectionText(c)}.</p>}</For>
              <Show when={h.connections.length === 0}><p class="pcard-note">No connection from this device to it is held.</p></Show>
              <For each={h.names}>{(n) => (
                <p data-row style={{ margin: '0 0 var(--hp-space-8)', 'overflow-wrap': 'anywhere' }}>{n.inferred ? 'Probably' : 'Known as'} <strong>{n.name}</strong><br /><span class="l0-muted">{nameText(n)}</span></p>
              )}</For>
              <p class="pcard-note">{othersText(h.others)}{h.complete ? '' : ' The device could not give everything it holds.'}</p>
            </Show>
          </div>
        )}</For>
        <p class="pcard-note">From the last 7 days of what this device saw. It reads only; nothing is decided from it.</p>
      </div>
    </Show>
  );
};

export default NetworkHistory;
