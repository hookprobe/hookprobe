/**
 * obsLive — Observe (§3, Senzorium) real-data layer: `GET /api/flows` (the live event stream) and
 * `GET /api/devices` (asset inventory).
 *
 * `flows`/`devices` are NOT part of `/api/stream`'s poll payload (only detections/incidents/qsecbit
 * are — see `EvidenceGraph::poll_since`), so there is no SSE push for these two; a light poll
 * interval (`POLL_MS`) is the edge-cheap substitute (`ObserveApp` owns the interval's lifecycle via
 * `onMount`/`onCleanup`, this module just exposes a plain `refetch()`).
 *
 * HONESTY NOTE: `obsMock.ts`'s `SOURCES` (per-protocol ingest breakdown), `RETENTION_TIERS`
 * (pcap/events/alerts fill %) and the KPI row's `Retention window`/`Dropped %` have NO backing
 * read-API endpoint yet (no per-source counters, no retention-tier accounting exposed) — `ObserveApp`
 * keeps rendering `obsMock.ts`'s static values for those, clearly labelled "mock" in their panel
 * titles. `LIVE_EVENTS` (from flows) and `ASSET_GROUPS` (from devices, which carries no OS field —
 * rendered as a real ip/mac/last-seen list instead of a fabricated OS breakdown) ARE wired here.
 */

import { createEffect, createSignal } from 'solid-js';
import { fetchJson, formatTime, type FlowRow, type FlowsResponse, type DeviceRow, type DevicesResponse } from './api';
import { atMostEvery } from './timing';

export type LiveStatus = 'loading' | 'live' | 'error';

export const [flows, setFlows] = createSignal<FlowRow[]>([]);
export const [flowsStatus, setFlowsStatus] = createSignal<LiveStatus>('loading');
export const [flowsError, setFlowsError] = createSignal<string | null>(null);

export const [devices, setDevices] = createSignal<DeviceRow[]>([]);
export const [devicesStatus, setDevicesStatus] = createSignal<LiveStatus>('loading');
export const [devicesError, setDevicesError] = createSignal<string | null>(null);

/** Whether the device has sent its list. Before that, "no devices" is not known. */
export const devicesKnown = (): boolean => devicesStatus() === 'live' || devices().length > 0;

const FLOW_LIMIT = 100;
const DEVICE_LIMIT = 200;

export async function refetch(flowLimit = FLOW_LIMIT): Promise<void> {
  const [flowsResult, devicesResult] = await Promise.allSettled([
    fetchJson<FlowsResponse>(`/api/flows?limit=${flowLimit}`),
    fetchJson<DevicesResponse>(`/api/devices?limit=${DEVICE_LIMIT}`),
  ]);

  if (flowsResult.status === 'fulfilled') {
    setFlows(flowsResult.value.flows ?? []);
    setFlowsStatus('live');
    setFlowsError(null);
  } else {
    setFlowsStatus('error');
    setFlowsError(flowsResult.reason instanceof Error ? flowsResult.reason.message : String(flowsResult.reason));
  }

  if (devicesResult.status === 'fulfilled') {
    setDevices(devicesResult.value.devices ?? []);
    setDevicesStatus('live');
    setDevicesError(null);
  } else {
    setDevicesStatus('error');
    setDevicesError(devicesResult.reason instanceof Error ? devicesResult.reason.message : String(devicesResult.reason));
  }
}

/** The device list alone, for a page that only names devices by it: one request, and the flows are left as they are.
 *  A list that could not be read leaves the one held: a name is not taken away because one answer was lost. */
export async function readDevices(): Promise<void> {
  try {
    setDevices((await fetchJson<DevicesResponse>(`/api/devices?limit=${DEVICE_LIMIT}`)).devices ?? []);
    setDevicesStatus('live');
    setDevicesError(null);
  } catch (e) {
    console.debug('[hookprobe] /api/devices fetch failed:', e);
  }
}

const DEVICES_MS = 30_000;
/**
 * For a page that names its records by the device list. A name is only as good as the list: an address that went to another
 * device after the list was read would carry the old name on a newer record. So the list is read again when a newer record has
 * come (`newest` answers something else), at most every 30 s, and not for the first records, which the page reads next to
 * its first list. Call it where an effect can be made: in a component or in a root.
 */
export function devicesFollow(newest: () => string | undefined, live: () => boolean): void {
  const again = atMostEvery(DEVICES_MS, () => void readDevices());
  let listed = false, held: string | undefined;
  createEffect(() => {
    const id = newest();
    if (!live()) return;
    if (listed && id !== held) again();
    listed = true; held = id;
  });
}

export { formatTime };
