// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * sourceName — who a detection is about, in words.
 *
 * The device keeps sources as IPv4 numbers. For IPv6 it puts a number of its own in that place and serves it as if it
 * were an address: 240.0.0.0/5 stands for a source on the internet, 248.0.0.0/5 for a device here that uses IPv6 only
 * (os/kernel/kernel/src/srckey.rs). Nobody has such an address, so it is never shown as one. The number does tell two
 * of them apart, until the device restarts. No Solid, no fetch.
 */
export interface StandIn { kind: 'source' | 'device'; no: number }

/** What a number that stands for an IPv6 source stands for; null for a real address. Only for sources: a destination can be 255.255.255.255. */
export function standIn(ip: string): StandIn | null {
  const m = /^(24\d|25[0-5])\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const [a, b, c, d] = m.slice(1).map(Number);
  return { kind: a >= 248 ? 'device' : 'source', no: (a % 8) * 2 ** 24 + b * 65536 + c * 256 + d };
}

/** The address of a source, or what the device knows in its place. `mac`: the hardware address it gave (`src_device`). */
export function sourceText(ip: string, mac?: string): string {
  const s = standIn(ip);
  return mac ? `Device ${mac}` : s ? `${s.kind === 'device' ? 'IPv6-only device' : 'IPv6 source'} no. ${s.no}` : ip;
}
