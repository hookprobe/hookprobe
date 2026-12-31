/**
 * LanBetweenDevices — Protect, Enforcement & isolation: traffic between the owner's own devices, and what
 * was refused (`/api/health` `lan_relay` and `lan_ports`). Read only; the shared health read keeps it current.
 */
import { type Component, For, Show } from 'solid-js';
import { healthChecked } from '../store/health';
import { lanRelay, type LanRelay } from '../store/lanRelay';

const ROWS: { key: keyof LanRelay; label: string; means: string }[] = [
  { key: 'relayed', label: 'Passed between your devices', means: 'Traffic this device carried from one of your devices to another.' },
  { key: 'refusedPolicy', label: 'Refused by policy', means: 'A policy keeps one of the two devices away from the others, so a number above zero is the separation working.' },
  { key: 'refusedNotLeased', label: 'Refused: address not given to the sender', means: 'Traffic from an address this device did not give to that sender, or with addresses that do not match the ones it gave out.' },
  { key: 'discoveryCopies', label: 'Passed on so that devices find each other', means: 'Messages that devices send to find a printer, a TV or each other. A message passed on to five devices counts five times.' },
  { key: 'discoveryLimited', label: 'Not passed on: too many from one device', means: 'A device may send 30 of these messages in a second. More than that is not passed on, and the next second starts again. If this number keeps growing, a device may be slow to find.' },
  { key: 'refusedStationMac', label: 'Refused on the cable: address in use on the Wi-Fi', means: 'A frame on the network cable carried the hardware address of a device that was on the Wi-Fi at that moment. This can be a copied hardware address, and it can also be a computer that is connected with a cable and with Wi-Fi under one address.' },
  { key: 'movedToWifi', label: 'Moved from the cable to the Wi-Fi', means: 'How often a device that was known on the network cable was heard on the Wi-Fi. The same device can count more than once. If the cable is a network of its own, no device is remembered there and this stays at 0.' },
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
