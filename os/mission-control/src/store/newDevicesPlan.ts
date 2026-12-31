// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * newDevicesPlan — what a change of the setting for new devices (`POST /api/new-devices`, D-01) would do, in
 * sentences, from the device's own dry run. No request is made here.
 *
 * A device is NEW when it has neither a line in the signed DEVICES.TXT nor a zone that the owner gave it. The setting
 * touches new devices only. Approving one gives it a zone of its own, "Full access".
 */
import type { DiffLine } from '../components/PlanDiff';

export type NewSetting = 'full' | 'internet_only' | 'quarantine';
export const ZONE_NAME: Record<string, string> = { full: 'full access', internet_only: 'internet only', lan_only: 'local only', quarantine: 'Quarantine' };

/** One row of the dry run. `state`: new = can be approved here · listed = has a rule of its own · held = isolated or in Quarantine. */
export interface KnownDevice {
  mac: string; ip: string; active: boolean; private_mac: boolean; policy: string; policy_basis: string; isolated: boolean;
  state: 'new' | 'listed' | 'held'; approve: boolean; asker: boolean;
}
export interface NewDevicesAnswer {
  ok: boolean; refused?: string; dry_run?: boolean; seq?: number; before: NewSetting; after: NewSetting; approvals: number;
  asker?: { path: 'device' | 'management' | 'unknown'; mac: string | null };
  would_refuse?: string | null; devices?: KnownDevice[];
}

/** The device takes 1024 bytes in one request (`httpreq.rs` MAX_BODY). 13 for each address leave room for the reason and the password. */
export const APPROVE_MAX = 50;
/** Without colons and with a space between them: the shortest form that the device reads. */
export const approveField = (macs: Iterable<string>): string => [...macs].map((m) => m.replace(/:/g, '')).join(' ');

/**
 * Which devices are ticked at first. From full access to a restriction: all of them, so that nobody at home is cut off
 * unasked. When new devices are restricted already, the ones listed are those that wait, and none is let in unasked.
 */
export function firstTicks(a: NewDevicesAnswer): Set<string> {
  return new Set((a.devices ?? []).filter((d) => d.state === 'new' && (a.before === 'full' || d.asker)).map((d) => d.mac));
}

const ownRule = (d: KnownDevice) => d.policy_basis === 'signed' || d.policy_basis === 'owner_rule';
const n = (k: number, one: string, many: string) => (k === 1 ? one : many.replace('#', String(k)));

export function planLines(a: NewDevicesAnswer, name: (d: KnownDevice) => string): DiffLine[] {
  const to = ZONE_NAME[a.after];
  const lines: DiffLine[] = [{ kind: 'changed', text: `New devices: ${ZONE_NAME[a.before]} → ${to}` }];
  const all = a.devices ?? [];
  for (const d of all.filter((x) => !ownRule(x))) {
    if (a.after !== 'full' && d.approve && d.state === 'new') lines.push({ kind: 'added', text: `Approved, with full access: ${name(d)}` });
    else if (d.isolated) lines.push({ kind: 'changed', text: `${name(d)}: isolated now, then ${to}` });
    else if (d.policy !== a.after) lines.push({ kind: 'changed', text: `${name(d)}: ${ZONE_NAME[d.policy] ?? d.policy} → ${to}` });
    else lines.push({ kind: 'unchanged', text: `${name(d)}: stays on ${to}` });
  }
  const own = all.filter(ownRule).length;
  if (own) lines.push({ kind: 'unchanged', text: n(own, 'One device that has a zone of its own', '# devices that have a zone of their own') });
  return lines;
}

/** What the owner has to know before they approve it. */
export function planWarnings(a: NewDevicesAnswer): string[] {
  if (a.after === 'full') return ['A device that has never been here gets full access from then on, without asking you.'];
  const out = ['A device that is not in this list counts as new when it joins, also one that you know and that is switched off now.'];
  const priv = (a.devices ?? []).filter((d) => d.approve && d.state === 'new' && d.private_mac).length;
  if (priv) out.push(n(priv, 'One device that you approve uses a private address. When it changes that address, it is new again.', '# devices that you approve use private addresses. When one of them changes its address, it is new again.'));
  out.push('This does not stop a device that copies the address of an approved one, or two devices that reach each other over a network switch of your own.');
  return out;
}

/** What becomes of the change at a restart; null = the device did not say whether it keeps its owner rules. */
export function restartText(persistent: boolean | null): string {
  return persistent === null ? '' : persistent ? 'The device keeps this setting and your approvals across restarts.'
    : 'This device has no persistent journal: this setting and your approvals last until the next restart. After it, every new device gets full access again.';
}

/** Why the device would refuse this, in words for the page. An unknown reason is shown as the device says it. */
export function refusedBecause(why: string): string {
  if (/^lockout:/.test(why)) return 'The device would refuse this, because it would lock you out: approve the device that you are using now, or open Mission Control over the management network.';
  if (/^too many rules:/.test(why)) return 'The device would refuse this: its memory for your rules has no room for that many approvals. Nothing was changed.';
  return `The device would refuse this: ${why}`;
}
