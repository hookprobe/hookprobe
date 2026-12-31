// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * RefusedFrames — Protect, Enforcement & isolation: what the device refused before any owner rule
 * (`/api/health` `inspection`). Read only; the shared health read keeps it current.
 */
import { type Component, For, Show } from 'solid-js';
import { healthChecked } from '../store/health';
import { inspection, type Inspection } from '../store/inspection';

const ROWS: { key: keyof Inspection; label: string; means: string }[] = [
  { key: 'idsDropOut', label: 'Refused on the way out', means: 'Traffic from your devices that the inspection on this device did not let through.' },
  { key: 'idsDropIn', label: 'Refused on the way in', means: 'Traffic from the internet side that this device did not let through, including traffic from an address on hold.' },
  { key: 'bindDrop', label: 'Sender used an address it was not given', means: 'Traffic from one of your devices with an address this device had not given to it.' },
  { key: 'chaddrSpoof', label: 'Address request with somebody else’s hardware address', means: 'A request for an address named a hardware address that the sender could not use as its own, so it was not answered.' },
  { key: 'gwClaims', label: 'Unasked announcements of the internet gateway’s address', means: 'This device learned nothing from them, and the gateway itself can send one, too.' },
  { key: 'fragments', label: 'Broken-up packets refused', means: 'Pieces of larger packets that this device did not pass on, for example pieces that overlap or arrive out of order.' },
];

const RefusedFrames: Component = () => (
  <section class="pcard span-12" aria-label="Refused before any rule of yours">
    <p class="l0-label">Refused before any rule of yours</p>
    <p class="l0-card-sub">These counts are for IPv4, begin again when the device starts, and are kept only while the device is the access point.</p>
    <Show when={inspection()} fallback={<p class="pcard-note">{inspection() === undefined && !healthChecked() ? 'Reading from the device…' : 'Refused traffic: not reported.'}</p>}>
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

export default RefusedFrames;
