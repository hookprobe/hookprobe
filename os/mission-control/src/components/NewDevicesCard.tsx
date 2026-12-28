/**
 * NewDevicesCard — My Network: what happens to a new device and which ones wait for approval (D-01).
 * Read only: approving is the move to a zone in the device's drawer.
 */
import { type Component, For, Show, onCleanup, onMount } from 'solid-js';
import type { DeviceRow } from '../store/api';
import { newDevices, refreshNewDevices } from '../store/newDevices';
import { ago } from './LanAccessBlocked';

const WHAT = {
  full: 'A new device gets full access.',
  internet_only: 'A new device gets internet access only: no other local devices and no Mission Control.',
  quarantine: 'A new device goes to Quarantine: DHCP and DNS only.',
};

const NewDevicesCard: Component<{ rows: DeviceRow[]; nameOf: (d: DeviceRow) => string; onOpen: (id: string) => void }> = (props) => {
  onMount(() => {
    void refreshNewDevices();
    const t = setInterval(() => void refreshNewDevices(), 10_000);
    onCleanup(() => clearInterval(t));
  });
  const shown = () => {
    const v = newDevices();
    return v && (v.setting !== 'full' || v.warning) ? v : null;
  };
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
        <Show when={v().more}><p class="l0-card-sub">This list is not complete: there were more new devices than it keeps.</p></Show>
      </section>
    )}</Show>
  );
};

export default NewDevicesCard;
