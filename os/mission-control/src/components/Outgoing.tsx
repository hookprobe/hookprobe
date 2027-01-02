// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * Outgoing — what this server tried to connect to by itself (ADR 0089 Amendment A8), on Observe. Places that nothing had
 * allowed come first. Read-only: it blocks nothing. Rendered only where the device states `graph_outgoing`.
 */
import { type Component, For, Show, createEffect, createSignal } from 'solid-js';
import { cap } from '../store/capabilities';
import { fetchJson } from '../store/api';
import { ACCESS_CAP } from '../store/signIns';
import { OUTGOING_CAP, OUTGOING_PATH, expectedText, oddText, parseOutgoing, setByText, summary, type OutgoingView } from '../store/outgoing';

const SHOWN = 10;
const when = (s: number) => new Date(s * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
const line = { margin: '0 0 var(--hp-space-8)', 'overflow-wrap': 'anywhere' } as const;

const Outgoing: Component = () => {
  const [view, setView] = createSignal<OutgoingView | null>(null);
  const [state, setState] = createSignal<'loading' | 'done' | 'error'>('loading');
  const [all, setAll] = createSignal(false);
  const granted = () => cap(OUTGOING_CAP).state === 'granted';
  let begun = false;

  const load = async () => {
    setState('loading');
    let v: OutgoingView | null = null;
    try { v = parseOutgoing(await fetchJson<unknown>(OUTGOING_PATH)); } catch { /* said below */ }
    setView(v);
    setState(v ? 'done' : 'error');
  };
  createEffect(() => { if (granted() && !begun) { begun = true; void load(); } });

  return (
    <Show when={granted()}>
      <div class="pcard" data-outgoing style={{ 'margin-bottom': 'var(--hp-space-16)' }}>
        <p class="l0-label">What your server tried to connect to</p>
        <Show when={state() === 'loading'}><p class="pcard-note">Asking the server…</p></Show>
        <Show when={state() === 'error'}><p class="plan-diff-warn" role="status">The server did not answer. Nothing is known about its connections right now.</p></Show>
        <Show when={view()}>{(v) => (
          <>
            <p class={v().odd.length ? 'plan-diff-warn' : undefined} style={line} data-summary><strong>{summary(v())}</strong></p>
            <For each={all() ? v().odd : v().odd.slice(0, SHOWN)}>{(t) => (
              <p style={line} data-odd>{oddText(t)}<Show when={t.first}><span class="l0-muted"> · first {when(t.first)}<Show when={t.count > 1}>, last {when(t.last)}</Show></span></Show></p>
            )}</For>
            <Show when={!all() && v().odd.length > SHOWN}><button class="hp-btn" onClick={() => setAll(true)}>Show all {v().odd.length}</button></Show>
            <Show when={v().odd.length > 0}>
              <p class="pcard-note">If you do not know a place, somebody else may be using this server. Nothing was blocked.</p>
            </Show>
            <Show when={v().odd.length > 0 && v().expected.length > 0}><p class="l0-label">Allowed</p></Show>
            <For each={v().expected}>{(t) => (
              <p style={line} data-expected>{expectedText(t)}<Show when={setByText(t)}><span class="l0-muted"> · {setByText(t)}</span></Show></p>
            )}</For>
            <Show when={v().odd.length > 0 && !v().complete}><p class="pcard-note">Some connections may be missing from this list.</p></Show>
            <Show when={v().since}><p class="pcard-note" data-since>Watched since {when(v().since)}.</p></Show>
          </>
        )}</Show>
        <div class="l0-card-foot">
          <button class="hp-btn" disabled={state() === 'loading'} onClick={() => void load()}>Refresh</button>
          <Show when={cap(ACCESS_CAP).state === 'granted'}><a class="hp-btn" href="/admin/identity/#identity">Who signed in</a></Show>
        </div>
        <p class="pcard-note">Only what the server began by itself, at most 7 days back and never further than its last start. “Tried” does not mean that anybody answered. Visitors are not recorded here.</p>
      </div>
    </Show>
  );
};

export default Outgoing;
