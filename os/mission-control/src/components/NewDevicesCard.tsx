/**
 * NewDevicesCard — My Network: what happens to a new device and which ones wait for approval (D-01).
 * Approving one is the move to a zone in the device's drawer. Changing the setting: NewDevicesChange.
 */
import { type Component, For, Show, createMemo, createSignal, onCleanup, onMount } from 'solid-js';
import type { DeviceRow } from '../store/api';
import { newDevices, refreshNewDevices } from '../store/newDevices';
import { ago } from './LanAccessBlocked';
import NewDevicesChange from './NewDevicesChange';

const WHAT = {
  full: 'A new device gets full access.',
  internet_only: 'A new device gets internet access only: no other local devices and no Mission Control.',
  quarantine: 'A new device goes to Quarantine: DHCP and DNS only.',
};

const NewDevicesCard: Component<{ rows: DeviceRow[]; nameOf: (d: DeviceRow) => string; onOpen: (id: string) => void; onChanged?: () => void }> = (props) => {
  const [changing, setChanging] = createSignal(false);
  onMount(() => {
    void refreshNewDevices();
    const t = setInterval(() => void refreshNewDevices(), 10_000);
    onCleanup(() => clearInterval(t));
  });
  // One read that fails does not throw away a change that is half made: the last answer stays until it is closed.
  const shown = createMemo<ReturnType<typeof newDevices>>((last) => newDevices() ?? (changing() ? last : null), null);
  const restricted = () => shown()?.setting !== 'full';
  const waiting = () => [...(shown()?.waiting ?? [])].sort((a, b) => a.seen_s_ago - b.seen_s_ago);
  const listed = (mac: string) => props.rows.find((d) => d.mac?.toLowerCase() === mac.toLowerCase());

  return (
    <Show when={shown()}>{(v) => (
      <section class="l0-card" aria-label="New devices">
        <h2 class="zone-name">New devices</h2>
        <p class="l0-card-line">{WHAT[v().setting]}</p>
        <Show when={v().warning}><p class="plan-diff-warn" style={{ margin: 0 }} role="status">{v().warning}</p></Show>
        <Show when={restricted()}>
          <Show when={waiting().length > 0} fallback={<p class="l0-card-sub">No new device is listed as waiting for approval.</p>}>
            <p class="l0-card-sub">Waiting for approval. To approve one, open it and move it to a zone.</p>
            <For each={waiting()}>{(w) => (
              <Show when={listed(w.mac)} fallback={
                <p class="l0-card-sub">{w.mac}{w.private_mac ? ' (private)' : ''} · first seen {ago(w.seen_s_ago)} · not in the device list</p>
              }>{(d) => (
                <button class="dev-btn" onClick={() => props.onOpen(d().id)}>
                  <span class="dev-name">{props.nameOf(d())}</span>
                  <span>first seen {ago(w.seen_s_ago)}</span>
                </button>
              )}</Show>
            )}</For>
          </Show>
        </Show>
        <Show when={changing()} fallback={<div class="l0-card-foot"><button class="hp-btn" onClick={() => setChanging(true)}>Change this</button></div>}>
          <NewDevicesChange onClose={() => setChanging(false)} onChanged={props.onChanged}
            nameOf={(mac) => { const d = listed(mac); return d && props.nameOf(d); }} />
        </Show>
        <Show when={v().more}><p class="l0-card-sub">This list is not complete: there were more new devices than it keeps.</p></Show>
      </section>
    )}</Show>
  );
};

export default NewDevicesCard;
