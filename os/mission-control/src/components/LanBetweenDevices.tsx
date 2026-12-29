/**
 * LanBetweenDevices — Protect, Enforcement & isolation: traffic between the owner's own devices, and what
 * was refused (`/api/health` `lan_relay`). Read only; the shared health read keeps it current.
 */
import { type Component, For, Show } from 'solid-js';
import { healthChecked } from '../store/health';
import { lanRelay, type LanRelay } from '../store/lanRelay';

const ROWS: { key: keyof LanRelay; label: string; means: string }[] = [
  { key: 'relayed', label: 'Passed between your devices', means: 'Traffic this device carried from one of your devices to another.' },
  { key: 'refusedPolicy', label: 'Refused by policy', means: 'A policy keeps one of the two devices away from the others, so a number above zero is the separation working.' },
  { key: 'refusedNotLeased', label: 'Refused: address not given to the sender', means: 'Traffic from an address this device did not give to that sender, or with addresses that do not match the ones it gave out.' },
];

const LanBetweenDevices: Component = () => (
  <section class="pcard span-12" aria-label="Traffic between your own devices">
    <p class="l0-label">Traffic between your own devices</p>
    <p class="l0-card-sub">These counts start from the last start of the device.</p>
    <Show when={lanRelay()} fallback={<p class="pcard-note">{lanRelay() === undefined && !healthChecked() ? 'Reading from the device…' : 'Traffic between devices: not reported.'}</p>}>
      {(r) => (
        <For each={ROWS}>{(row) => (
          <>
            <span class="prow"><span>{row.label}</span><span>{r()[row.key]?.toLocaleString() ?? 'not reported'}</span></span>
            <p class="pcard-note">{row.means}</p>
          </>
        )}</For>
      )}
    </Show>
  </section>
);

export default LanBetweenDevices;
