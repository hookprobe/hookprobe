// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * SignIns — who signed in, from where, and what they did (ADR 0089 Amendment A5), in Administration under
 * "Identity and access". With an address (`?device=`) it asks about that device: the sessions that came from it,
 * its refused sign-ins, and whether detections name it. Read-only. Rendered only where the device states
 * `graph_access`.
 */
import { type Component, For, Show, createEffect, createSignal } from 'solid-js';
import { cap } from '../store/capabilities';
import { fetchJson } from '../store/api';
import { ACCESS_CAP, actText, isAddress, movedText, parseSignIns, placeText, refusalText, signInsHref, signInsPath, type SignInView } from '../store/signIns';

const SHOWN = 10;
const when = (s: number) => new Date(s * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
/** A link inside a sentence is underlined: colour alone would not show it. */
const inText = { 'text-decoration': 'underline' } as const;
const line = { margin: '0 0 var(--hp-space-8)', 'overflow-wrap': 'anywhere' } as const;

const SignIns: Component = () => {
  const asked = new URLSearchParams(location.search).get('device') ?? '';
  const addr = isAddress(asked) ? asked : '';
  const [view, setView] = createSignal<SignInView | null>(null);
  const [state, setState] = createSignal<'loading' | 'done' | 'unknown' | 'error'>('loading');
  const [all, setAll] = createSignal(false);
  const granted = () => cap(ACCESS_CAP).state === 'granted';
  let begun = false;

  const load = async () => {
    setState('loading');
    try {
      const v = parseSignIns(await fetchJson<unknown>(signInsPath(addr)));
      setView(v);
      setState(v ? 'done' : 'error');
    } catch (e) {
      setView(null);
      setState(addr && /HTTP 404$/.test(String((e as Error).message)) ? 'unknown' : 'error');
    }
  };
  createEffect(() => { if (granted() && !begun) { begun = true; void load(); } });

  return (
    <Show when={granted()}>
      <div class="pcard" data-sign-ins>
        <p class="l0-label">{addr ? `Sign-ins from ${addr}` : 'Who signed in'}</p>
        <Show when={state() === 'loading'}><p class="pcard-note">Asking the device…</p></Show>
        <Show when={state() === 'error'}><p class="plan-diff-warn" role="status">The device did not answer. Nothing is known about sign-ins right now.</p></Show>
        <Show when={state() === 'unknown'}><p class="pcard-note">No device with this address is known here now.</p></Show>
        <Show when={view()}>{(v) => (
          <>
            <Show when={addr && v().detections > 0}>
              <p style={line} data-both>{v().detections === 1 ? 'One detection names' : `${v().detections} detections name`} this device too. <a style={inText} href={`/investigate/incident/?id=${encodeURIComponent(`inc:heqk:${addr}`)}`}>Open its incident</a></p>
            </Show>
            <Show when={v().sessions.length === 0}><p class="pcard-note">{addr ? 'No session from this device is held.' : 'No session is held.'}</p></Show>
            <For each={all() ? v().sessions : v().sessions.slice(0, SHOWN)}>{(s) => (
              <div data-session={s.session}>
                <p style={line}><strong>{s.user}</strong>{s.at ? `, signed in ${when(s.at)}` : ', time not known'}{s.ended ? ', ended' : ''}</p>
                <For each={s.from}>{(p) => (
                  <p style={line} data-row>From {placeText(p)}<Show when={p.local && p.address && p.address !== addr}>{' '}<a style={inText} href={signInsHref(p.address)}>All from here</a></Show></p>
                )}</For>
                <For each={s.did}>{(a) => <p style={line} data-row>{actText(a)}<Show when={a.last}><span class="l0-muted"> · {when(a.last)}</span></Show></p>}</For>
                <Show when={movedText(s)}><p class="pcard-note" data-moved>{movedText(s)}</p></Show>
              </div>
            )}</For>
            <Show when={!all() && v().sessions.length > SHOWN}><button class="hp-btn" onClick={() => setAll(true)}>Show all {v().sessions.length}</button></Show>
            <For each={v().refused.slice(0, SHOWN)}>{(r) => <p style={line} data-refused>{refusalText(r)}<Show when={r.last}><span class="l0-muted"> · {when(r.last)}</span></Show></p>}</For>
            <Show when={v().refused.length > SHOWN}><p class="pcard-note">Showing {SHOWN} of {v().refused.length} sources of refused sign-ins.</p></Show>
            <Show when={!v().complete}><p class="pcard-note">Some sign-ins or actions may be missing from this list.</p></Show>
          </>
        )}</Show>
        <div class="l0-card-foot">
          <button class="hp-btn" disabled={state() === 'loading'} onClick={() => void load()}>Refresh</button>
          <Show when={addr}><a class="hp-btn" href="/admin/identity/#identity">All sign-ins</a></Show>
        </div>
        <p class="pcard-note">Up to 7 days. It is a view, not a lasting record, and it reads only.</p>
      </div>
    </Show>
  );
};

/** On an incident: the way to the sign-ins of its device. */
export const SignInsLink: Component<{ address: string | undefined }> = (p) => (
  <Show when={cap(ACCESS_CAP).state === 'granted' && isAddress(p.address)}>
    <a class="hp-btn" data-sign-ins-link href={signInsHref(p.address!)}>Sign-ins from this device</a>
  </Show>
);

export default SignIns;
