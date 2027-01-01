// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * OwnerLabel — "Was this right?" on an incident or a detection (ADR 0089 D6).
 *
 * Two taps: a verdict, then a reason from a closed list; "Not sure" stores at once. The stored label
 * is shown with a way to change it. Nothing is typed, so nothing private can end up in the record.
 * Rendered only where the device grants `graph_labels`.
 */
import { type Component, For, Show, createEffect, createSignal } from 'solid-js';
import { cap } from '../store/capabilities';
import { formatTime } from '../store/api';
import { post } from '../store/actions';
import { LABEL_CAP, VERDICTS, labelText, parseLabel, reasonText, reasonsFor, type OwnerLabel as Label, type Reason, type Verdict } from '../store/ownerLabel';

interface LabelAnswer { ok: boolean; refused?: string; kept?: string }

/** Store a label. Resolves to the stored label and how long the device keeps it, or throws the device's refusal. */
async function sendLabel(target: string, verdict: Verdict, reason: Reason): Promise<{ label: Label; kept: string }> {
  const a = await post<LabelAnswer>('/api/graph/label', { target, verdict, reason });
  if (!a.ok) throw new Error(a.refused || 'The device did not store it.');
  return { label: { verdict, reason, at: Math.floor(Date.now() / 1000) }, kept: typeof a.kept === 'string' ? a.kept : '' };
}

/** `compact`: for a row in a list (the Detect feed). One small button until it is pressed; no card around it. */
const OwnerLabel: Component<{ target: string; label: unknown; compact?: boolean }> = (p) => {
  const [open, setOpen] = createSignal(false);
  const [stored, setStored] = createSignal<Label | null>(null);
  const [verdict, setVerdict] = createSignal<Verdict | null>(null);
  const [editing, setEditing] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [note, setNote] = createSignal('');
  createEffect(() => { setStored(parseLabel(p.label)); setVerdict(null); setEditing(false); setNote(''); setOpen(false); });

  const store = async (v: Verdict, r: Reason) => {
    setBusy(true); setNote('');
    try {
      const a = await sendLabel(p.target, v, r);
      setStored(a.label); setEditing(false); setVerdict(null);
      setNote(a.kept === 'until restart' ? 'Stored on this device until it restarts.' : 'Stored on this device.');
    } catch (e) {
      setNote(`Not stored: ${e instanceof Error ? e.message : String(e)}`);
    } finally { setBusy(false); }
  };
  const pick = (v: Verdict) => (v === 'unsure' ? void store(v, 'other') : setVerdict(v));

  return (
    <Show when={cap(LABEL_CAP).state === 'granted'}>
      <div class={p.compact ? undefined : 'pcard'} data-owner-label style={p.compact ? { 'margin-top': '8px' } : undefined}>
        <Show when={!p.compact}><p class="l0-label">Was this right?</p></Show>
        <Show when={stored() && !editing()} fallback={
          <Show when={!p.compact || open() || editing()} fallback={<button class="hp-btn" onClick={() => setOpen(true)}>Was this right?</button>}>
            <Show when={!verdict()} fallback={
              <>
                <p class="l0-card-sub">Why?</p>
                <div style={{ display: 'flex', 'flex-wrap': 'wrap', gap: '8px' }}>
                  <For each={reasonsFor(verdict()!)}>{(r) => <button class="hp-btn" disabled={busy()} onClick={() => void store(verdict()!, r)}>{reasonText(r)}</button>}</For>
                  <button class="hp-btn" disabled={busy()} onClick={() => setVerdict(null)}>Back</button>
                </div>
              </>
            }>
              <div style={{ display: 'flex', 'flex-wrap': 'wrap', gap: '8px' }}>
                <For each={VERDICTS}>{([v, t]) => <button class="hp-btn" disabled={busy()} onClick={() => pick(v)}>{t}</button>}</For>
                <Show when={editing() || (p.compact && open())}><button class="hp-btn" onClick={() => { setEditing(false); setOpen(false); }}>Cancel</button></Show>
              </div>
            </Show>
            <Show when={!p.compact}><p class="pcard-note">Your answer stays on this device unless you save it as a file. It teaches nothing by itself and changes no rule.</p></Show>
          </Show>
        }>
          <p style={{ margin: 0 }}>{labelText(stored()!)}</p>
          <span class="prow"><span>{stored()!.at ? `Marked at ${formatTime(stored()!.at)}` : 'Marked (the device had no clock)'}</span><span><button class="hp-btn" onClick={() => setEditing(true)}>Change</button></span></span>
        </Show>
        <Show when={note()}><p class="pcard-note" role="status">{note()}</p></Show>
      </div>
    </Show>
  );
};

export default OwnerLabel;
