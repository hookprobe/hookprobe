// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * deviceNames — the one name a device is shown under, and what that name rests on.
 *
 * A row of `GET /api/devices` can carry five things to call a device by. Read in `mcstate.rs` (`render_lease_devices`) and
 * `devpolicy.rs` (`label_of`) on 2026-12-31:
 *
 *   label       the owner's name for the device, else the one in the signed device list
 *   mdns_name   what the device announced about itself (mDNS / SSDP), as it sent it
 *   hostname    the name the device sent when it asked for an address (DHCP)
 *   mdns_model  the model that it announced
 *   model       what the gateway takes it for, from its hardware address and from what it sent with its request: a guess
 *
 * Only the first is somebody's decision. The others are the device's own word or the gateway's guess, and any device can send
 * any name. Every page takes the first of the five that the row has, in this order, so a device has one name everywhere.
 */
import type { DeviceRow } from './api';

export type NameBasis = 'label' | 'announced' | 'hostname' | 'announced_model' | 'model';
export type Nameable = Partial<Pick<DeviceRow, 'label' | 'mdns_name' | 'hostname' | 'mdns_model' | 'model'>>;

const ORDER: readonly [keyof Nameable, NameBasis][] = [
  ['label', 'label'], ['mdns_name', 'announced'], ['hostname', 'hostname'], ['mdns_model', 'announced_model'], ['model', 'model'],
];

/** What a name rests on, for a page that is read as evidence. */
export const NAME_BASIS: Record<NameBasis, string> = {
  label: 'Given by the owner, or by the signed device list.',
  announced: 'Announced by the device itself. Not checked.',
  hostname: 'Sent by the device when it asked for an address. Not checked.',
  announced_model: 'A model that the device announced, not a name. Not checked.',
  model: 'What the gateway takes the device for, not a name. A guess.',
};

/** The name of a device row and what it rests on; null when the row has none of the five. */
export function named(d: Nameable | null | undefined): { name: string; basis: NameBasis } | null {
  for (const [key, basis] of ORDER) {
    const name = d?.[key];
    if (name) return { name, basis };
  }
  return null;
}
