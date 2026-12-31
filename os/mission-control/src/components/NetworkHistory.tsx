// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * NetworkHistory — "What this device did with that address" on the incident view and in a detection's trace (ADR 0089 A4).
 *
 * For the newest detections it is given (at most three, one card row per distinct address) it asks the
 * device what its evidence graph holds: the connections, the names the address was reached under and
 * how each is known, and how many other devices talk to the same address. Read-only. Rendered only
 * where the device states `graph_explain`.
 */
import { type Component, For, Show, createEffect, createSignal, onCleanup } from 'solid-js';
import { cap } from '../store/capabilities';
import { fetchJson } from '../store/api';
import AddressUsers from './AddressUsers';
import DeviceReach from './DeviceReach';
import { EXPLAIN_CAP, STARTED_NOTE, ageS, connectionText, minuteText, parseGraphClock, nameText, othersText, parseExplain, sequencesToAsk, type NetworkHistory as History } from '../store/graphExplain';

const AGAIN_MS = 10_000;
/** `none`: the detections name no address; `gone`: the device does not hold them any more; `part`, `error`: some or all were not answered. */
type State = 'loading' | 'done' | 'none' | 'gone' | 'part' | 'error';

const NetworkHistory: Component<{ related: string[] }> = (p) => {
  const [rows, setRows] = createSignal<History[]>([]);
  const [state, setState] = createSignal<State>('loading');
  /** When this page read the answers (its own clock, seconds), and the device's seconds then. */
  const [read, setRead] = createSignal<{ at: number; now: number | null } | null>(null);
  const granted = () => cap(EXPLAIN_CAP).state === 'granted';
  const device = () => rows().find((h) => h.device !== null)?.device ?? null;
  let asked = '';
  let timer: ReturnType<typeof setTimeout> | undefined;
  const stop = () => { asked = ''; clearTimeout(timer); };
  onCleanup(stop);

  const ask = async (seqs: number[], key: string) => {
    if (document.hidden) { timer = setTimeout(() => void ask(seqs, key), AGAIN_MS); return; }
    const res = await Promise.allSettled(seqs.map((n) => fetchJson<unknown>(`/api/graph/explain?det=${n}`)));
    if (key !== asked) return;
    const out: History[] = [];
    let missed = 0, gone = 0;
    for (const r of res) {
      if (r.status === 'rejected') { if (/HTTP 404/.test(String(r.reason))) gone += 1; else missed += 1; continue; }
      const h = parseExplain(r.value);
      if (h && !h.answered) missed += 1;
      else if (h && !out.some((o) => o.address === h.address)) out.push(h);
    }
    // A record's time counts from the device's start. Only the graph's state route says what that counter shows now, so it
    // is asked once, and only when a row has a time to show.
    let now: number | null = null;
    if (out.some((h) => h.now === null && (h.connections.some((c) => c.last !== null) || h.names.some((n) => n.asked && n.askedLast !== null)))) {
      now = await fetchJson<unknown>('/api/graph').then(parseGraphClock, () => null);
      if (key !== asked) return;
    }
    setRead({ at: Date.now() / 1000, now });
    setRows(out);
    setState(missed ? (out.length ? 'part' : 'error') : out.length ? 'done' : gone === res.length ? 'gone' : 'none');
    if (missed) timer = setTimeout(() => void ask(seqs, key), AGAIN_MS);
  };

  createEffect(() => {
    const seqs = sequencesToAsk(p.related), key = seqs.join(',');
    if (!granted() || !key) { stop(); return; }
    if (key === asked) return;
    stop();
    asked = key;
    setRows([]); setRead(null); setState('loading');   // never another detection's rows under this one
    void ask(seqs, key);
  });

  /** The time of a row's last start: this page's clock at the reading, less the age the device counts. '' when it cannot be said. */
  const at = (h: History, last: number | null) => {
    const r = read(), age = ageS(last, h.now ?? r?.now ?? null);
    return r && age !== null ? minuteText(r.at - age) : '';
  };

  return (
    <Show when={granted() && sequencesToAsk(p.related).length > 0}>
      <div class="pcard" data-network-history>
        <p class="l0-label">Network history</p>
        <Show when={state() === 'loading'}><p class="pcard-note">Asking the device…</p></Show>
        <Show when={state() === 'error'}><p class="pcard-note">The device did not answer. Trying again every 10 s.</p></Show>
        <Show when={state() === 'none'}><p class="pcard-note">No destination address was recorded, so there is nothing to look up.</p></Show>
        <Show when={state() === 'gone'}><p class="pcard-note">The device no longer holds this, so there is nothing to look up.</p></Show>
        <For each={rows()}>{(h) => (
          <div data-address={h.address}>
            <p style={{ margin: '0 0 4px' }}><strong>{h.address}</strong></p>
            <Show when={h.connections.length + h.names.length > 0} fallback={<p class="pcard-note">{!h.named ? 'The device cannot tell which device on this network this was, so nothing was looked up.' : h.note || 'Nothing is held about this device and this address.'}</p>}>
              <For each={h.connections}>{(c) => <p data-row style={{ margin: '0 0 var(--hp-space-8)' }}>This device started a connection: {connectionText(c, at(h, c.last))}.</p>}</For>
              <Show when={h.connections.length > 0}><p class="pcard-note" data-started-note>{STARTED_NOTE}</p></Show>
              <Show when={h.connections.length === 0}><p class="pcard-note">No connection started by this device to it is held.</p></Show>
              <For each={h.names}>{(n) => (
                <p data-row style={{ margin: '0 0 var(--hp-space-8)', 'overflow-wrap': 'anywhere' }}>{n.inferred ? 'Probably' : 'Known as'} <strong>{n.name}</strong><br /><span class="l0-muted">{nameText(n, n.asked ? at(h, n.askedLast) : '')}</span></p>
              )}</For>
              <p class="pcard-note">{othersText(h.others)}{h.complete ? '' : ' The device could not give everything it holds.'}</p>
            </Show>
            <AddressUsers address={h.address} device={h.device} />
          </div>
        )}</For>
        {/* one device: the detections of an incident have one source */}
        <Show when={device() !== null}><DeviceReach device={device()!} /></Show>
        <Show when={state() === 'part'}><p class="pcard-note">The device did not answer for every detection. Trying again every 10 s.</p></Show>
        <p class="pcard-note">From what this device saw in the last 7 days, and only since it last started<Show when={read() && rows().length > 0}>, as it stood at {minuteText(read()!.at)}</Show>. It reads only; nothing is decided from it.</p>
      </div>
    </Show>
  );
};

export default NetworkHistory;
