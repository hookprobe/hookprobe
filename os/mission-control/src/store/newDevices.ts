/**
 * newDevices — `GET /api/new-devices` (D-01): the owner's setting for devices never seen before, the
 * device's warning, and the new restricted devices waiting. A change goes through the device's dry run first
 * (`previewNewDevices`), then a reason and the device password, then the read-back.
 */
import { createSignal } from 'solid-js';
import { fetchJson } from './api';
import { post } from './actions';
import { approve } from './approve';
import { ownerRules, refreshOwnerRules } from './ownerRules';
import { approveField, restartText, ZONE_NAME, type NewDevicesAnswer, type NewSetting } from './newDevicesPlan';
import type { ApplyUpdate } from '../components/PlanDiff';
import { refusedText } from './refused';

export interface WaitingDevice { mac: string; policy: string; private_mac: boolean; seen_s_ago: number }
export interface NewDevicesView {
  setting: NewSetting;
  warning: string | null;
  /** What the last start lost; absent on an older device. */
  journal_damaged?: boolean;
  journal_rollback?: boolean;
  devices_file_refused?: boolean;
  waiting: WaitingDevice[];
  more: boolean;
}

/** Null when the device does not report it (not read yet, an older device, or a failed read). */
export const [newDevices, setNewDevices] = createSignal<NewDevicesView | null>(null);

export async function refreshNewDevices(): Promise<void> {
  try {
    const v = await fetchJson<NewDevicesView>('/api/new-devices');
    const known = ['full', 'internet_only', 'quarantine'].includes(v.setting) && Array.isArray(v.waiting);
    setNewDevices(known ? v : null);
  } catch {
    setNewDevices(null);
  }
}

const send = (value: NewSetting, macs: string[], more: Record<string, string>) =>
  post<NewDevicesAnswer>('/api/new-devices', { value, ...(macs.length ? { approve: approveField(macs) } : {}), ...more });

/** What the device would do; nothing is written. It carries every device it knows, and `would_refuse`. */
export async function previewNewDevices(value: NewSetting, macs: string[]): Promise<NewDevicesAnswer> {
  const a = await send(value, macs, { reason: 'preview from Mission Control', dry_run: '1' });
  if (!ownerRules()) await refreshOwnerRules();   // the plan says whether the change outlasts a restart
  if (!a.ok) throw new Error(refusedText(a.refused, 'The device refused the preview'));
  return a;
}

/** Approve: a reason and the device password, then the approvals and the setting in one request. */
export async function applyNewDevices(value: NewSetting, macs: string[]): Promise<{ id: string; note: string }> {
  const a = await approve({
    title: value === 'full' ? 'Give every new device full access?' : `Put every new device on ${ZONE_NAME[value]}?`,
    body: `${value === 'full' ? 'The devices that wait now get full access too.' : 'Until you approve it.'} ${restartText(ownerRules()?.persistent ?? null)}`.trim(),
    confirm: 'Approve', reason: {}, key: {},
  });
  if (!a) throw new Error('Cancelled.');
  const o = await send(value, macs, { reason: a.reason, permanent: 'true', owner_key: a.key });
  if (!o.ok) throw new Error(refusedText(o.refused));
  return { id: `new_devices|${o.seq ?? 0}`, note: o.seq ? `Journal record ${o.seq}.` : '' };
}

/** PlanDiff `watch`: verified only when the device reports the setting and has a rule for each approved device. */
export function verifyNewDevices(value: NewSetting, macs: string[], onVerified?: () => void) {
  return (_id: string, update: (u: ApplyUpdate) => void): (() => void) => {
    let stop = false;
    update({ state: 'applying' });
    void (async () => {
      let missing = 0;
      for (let i = 0; i < 5 && !stop; i++) {
        await refreshNewDevices();
        const v = await refreshOwnerRules();
        const ruled = new Set((v?.rules ?? []).filter((r) => r.kind === 'device_policy').map((r) => r.target.toLowerCase()));
        missing = macs.filter((m) => !ruled.has(m.toLowerCase())).length;
        if (v && newDevices()?.setting === value && missing === 0) {
          if (stop) return;
          onVerified?.();
          const now = `New devices now get ${ZONE_NAME[value]}.`;
          update(ownerRules()?.persistent ? { state: 'verified', detail: now } : { state: 'volatile', detail: `${now} This device has no persistent journal, so the change is lost at the next restart.` });
          return;
        }
        await new Promise((res) => setTimeout(res, 1000));
      }
      if (!stop) update({ state: 'failed', detail: newDevices()?.setting === value && missing
        ? `The setting is in force, but the device lists no rule for ${missing} of the devices that you approved. Look at them in the list.`
        : 'The device did not report the new setting. Look at it here before you try again.' });
    })();
    return () => { stop = true; };
  };
}
