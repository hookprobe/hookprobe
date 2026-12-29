/**
 * newDevices — `GET /api/new-devices` (D-01): the owner's setting for devices never seen before, the
 * device's warning, and the new restricted devices waiting. Read only.
 */
import { createSignal } from 'solid-js';
import { fetchJson } from './api';

export interface WaitingDevice { mac: string; policy: string; private_mac: boolean; seen_s_ago: number }
export interface NewDevicesView {
  setting: 'full' | 'internet_only' | 'quarantine';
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
