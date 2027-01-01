// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/** AccessRecord — what was done and refused since the last start, newest first. Read-only; not there when the device does not answer. */
import { type Component, For, Show, createSignal, onMount } from 'solid-js';
import { type AccessRow, fetchAccess, opText, recordFile, whatText, whenText } from '../store/accessRecord';
import { download } from '../store/signing';

const SHOWN = 10;
const line = { margin: '0 0 var(--hp-space-8)', 'overflow-wrap': 'anywhere' } as const;

const AccessRecord: Component = () => {
  const [rows, setRows] = createSignal<AccessRow[] | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [failed, setFailed] = createSignal(false);
  const [all, setAll] = createSignal(false);

  const load = async () => {
    setBusy(true);
    const got = await fetchAccess().catch(() => null);
    if (got) setRows(got);
    setFailed(!got);
    setBusy(false);
  };
  onMount(() => void load());

  return (
    <Show when={rows()}>{(list) => (
      <div class="pcard" data-access-record>
        <p class="l0-label">What was done and refused</p>
        <Show when={failed()}><p class="plan-diff-warn" role="status">The device did not answer. This list is from the last time it did.</p></Show>
        <Show when={list().length === 0}><p class="pcard-note">Nothing yet since the last start.</p></Show>
        <For each={all() ? list() : list().slice(0, SHOWN)}>{(r) => (
          <p style={line} data-row>
            <strong>{whatText(r.what)}</strong>
            <Show when={opText(r.what, r.op)}>{(op) => <>: {op()}</>}</Show>
            {r.src_ip ? `, from ${r.src_ip}` : ', address not known'}
            {r.count > 1 ? `, ${r.count} times` : ''}
            <Show when={r.why}>. Reason: {r.why}</Show>
            <span class="l0-muted"> · {whenText(r.first, r.last)}</span>
          </p>
        )}</For>
        <div class="l0-card-foot">
          <Show when={!all() && list().length > SHOWN}><button class="hp-btn" onClick={() => setAll(true)}>Show all {list().length}</button></Show>
          <Show when={list().length > 0}>
            <button class="hp-btn" onClick={() => download(`hookprobe-access-record-${new Date().toISOString().slice(0, 10)}.csv`, recordFile(list()), 'text/csv')}>Save {list().length} row{list().length === 1 ? '' : 's'} as CSV</button>
          </Show>
          <button class="hp-btn" disabled={busy()} onClick={() => void load()}>Read again</button>
        </div>
        <Show when={list().length > 0}><p class="pcard-note">The file stays on this computer. It holds only what happened since the last start.</p></Show>
        <p class="pcard-note">Kept in memory. It begins again after each restart.</p>
        <p class="pcard-note">A plan that you only looked at is listed as accepted too.</p>
      </div>
    )}</Show>
  );
};

export default AccessRecord;
