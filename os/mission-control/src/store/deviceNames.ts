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

/**
 * The device that had `ip` at the time `at` (epoch seconds), among the rows of the device list. `earlier`: a device has the
 * address now, but the record is older than its lease, so it is about whoever had the address before, and no row says who.
 *
 * Read in `dhcpd.rs` (`alloc_for`) and `mcstate.rs` on 2026-12-31. An address belongs to one slot of the lease table, and a
 * hardware address keeps its slot. A slot goes to another device only when a new lease is written, and that lease starts then
 * (`first`, sent as `first_seen`). The lease table is not kept through a restart: afterwards the addresses are given out anew,
 * in the order in which the devices ask. The detections of before a restart are listed again. So of a record that is older
 * than the lease of the device at its address, nothing says whose it is: the same device can have had the address before a
 * restart too. Only a row that is a lease (`source` "dhcp") can tell; for any other row `first_seen` is the first time the
 * gateway saw the address, and nothing follows from it.
 *
 * The device has the same rule for the network history of a detection (`mcstate.rs`, `explain_mac`): "the lease must have
 * begun before the detection, or the address has since gone to another device". It allows one second, because a lease's times
 * are whole seconds (`explain_lease_covers`), and so does this.
 */
const LEASE_ROUNDING_S = 1;
export function holderAt<T extends Pick<DeviceRow, 'ip'> & Partial<Pick<DeviceRow, 'first_seen' | 'source'>>>(devices: readonly T[], ip: string, at?: number | null): { device?: T; earlier: boolean } {
  const device = devices.find((d) => d.ip === ip);
  const earlier = !!device && device.source === 'dhcp' && typeof at === 'number' && typeof device.first_seen === 'number' && at + LEASE_ROUNDING_S < device.first_seen;
  return earlier ? { earlier } : { device, earlier };
}
/** Said in place of a name when the record is older than the lease of the device at its address. */
export const EARLIER_HOLDER = 'Not known. The device that has this address now got it after this was recorded.';

/**
 * Two records of one address, made at `a` and `b`: were they one device's, as far as the leases tell? Only when the older one
 * is not older than the lease that the address has now. Before that lease no row says who had the address.
 */
export const oneHolder = (devices: Parameters<typeof holderAt>[0], ip: string, a: number, b: number): boolean => !holderAt(devices, ip, Math.min(a, b)).earlier;
/** Said of two records of one address when `oneHolder` is false. */
export const NEW_LEASE_BETWEEN = 'Whether it was the same device is not known: the address got a new lease after the older record.';

/** The name of a device row and what it rests on; null when the row has none of the five. */
export function named(d: Nameable | null | undefined): { name: string; basis: NameBasis } | null {
  for (const [key, basis] of ORDER) {
    const name = d?.[key];
    if (name) return { name, basis };
  }
  return null;
}
