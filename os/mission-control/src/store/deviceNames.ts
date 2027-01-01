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
import type { DetectionRow, DeviceRow, IncidentRow } from './api';
import { sourceText, standIn } from './sourceName.ts';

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

type Rows = readonly (Nameable & Pick<DeviceRow, 'ip'> & Partial<Pick<DeviceRow, 'first_seen' | 'source'>>)[];

/**
 * A record of `ip` made at `at`, for a list: "laptop · 10.99.0.7" when the device that had the address then has a name, else
 * the address alone. The address always stays: any device can send any name, and the address is what the gateway itself saw.
 */
export function whoAt(devices: Rows, ip: string, at?: number | null): string {
  const name = named(holderAt(devices, ip, at).device)?.name;
  return name ? `${name} · ${ip}` : ip;
}

/**
 * What an action is about (`target` of `/api/actions`: a hardware address, an address, a domain or an incident), for a list: with the
 * name of the device when one is known. A hardware address is always the same device. An address is the device that has it now, which is
 * right for an action in force; `past`, for the record of actions, leaves it alone, because the row has no time.
 */
export function targetText(devices: readonly (Nameable & Pick<DeviceRow, 'ip'> & Partial<Pick<DeviceRow, 'mac'>>)[], target: string, past = false): string {
  const mac = target.toLowerCase();
  const device = devices.find((d) => d.mac?.toLowerCase() === mac) ?? (past ? undefined : devices.find((d) => d.ip === target));
  const name = named(device)?.name;
  return name ? `${name} · ${target}` : target;
}

/** Who a detection is about, for a list. A source that is no IPv4 address of this network is said as before (`sourceText`). */
export const detectionSource = (devices: Rows, d: Pick<DetectionRow, 'src_ip' | 'ts' | 'src_device'>): string =>
  (d.src_device || !d.src_ip || standIn(d.src_ip) ? sourceText(d.src_ip, d.src_device) : whoAt(devices, d.src_ip, d.ts));

/**
 * Who an incident is about. heqk makes one incident of all the detections it keeps from one address, and gives it the time of
 * the newest (`incident_of`, `render_incident` in `mcstate.rs`, read on 2027-01-01). So an incident is one device's only as far
 * as the lease of its address covers its oldest detection.
 *
 * `times`: when its detections were made, as far as this page holds them. `count`: how many the device counts for it
 * (`evidence`). The list of detections says no total and can come cut (`render_detections`), so with fewer held than counted
 * the oldest is not known here: then a lease names nobody, and nothing is said about a new lease either.
 * `newLease`: the address got a new lease after the oldest detection.
 */
export function incidentSource(devices: Rows, ip: string, times: readonly number[], count: number): { text: string; newLease: boolean } {
  if (!ip || standIn(ip)) return { text: sourceText(ip), newLease: false };
  const all = times.length > 0 && times.length >= count;
  const row = devices.find((d) => d.ip === ip);
  if (!all) return { text: row && row.source !== 'dhcp' ? whoAt(devices, ip) : ip, newLease: false };
  const oldest = Math.min(...times);
  return { text: whoAt(devices, ip, oldest), newLease: holderAt(devices, ip, oldest).earlier };
}
/** Said of an incident when `incidentSource` finds a new lease. */
export const INCIDENT_NEW_LEASE = 'Whether all of these were one device is not known: the address got a new lease after the oldest of them.';

/**
 * How many detections the device counts for an incident of its list. A row of `GET /api/incidents` has no number of its own:
 * heqk writes it at the end of the title, "… from 10.99.0.7 (3 detections)" (`render_incidents` in `mcstate.rs`, read on
 * 2027-01-01). A title without it, or one that came cut, gives no number here, and then a lease names nobody.
 */
export const countInTitle = (title: string): number => Number(/ \((\d+) detections\)$/.exec(title)?.[1] ?? Infinity);

/** Who an incident of the list is about: `incidentSource`, from the detections that this page holds. */
export const incidentRowSource = (devices: Rows, detections: readonly Pick<DetectionRow, 'src_ip' | 'ts'>[], i: Pick<IncidentRow, 'device_ip' | 'title'>): { text: string; newLease: boolean } =>
  incidentSource(devices, i.device_ip, detections.filter((d) => d.src_ip === i.device_ip).map((d) => d.ts), countInTitle(i.title));
