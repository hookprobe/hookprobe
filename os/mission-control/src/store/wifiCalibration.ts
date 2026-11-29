/**
 * wifiCalibration — `GET /api/wifi/calibration` (heqk, ADR 0073 D9 / gap G56): the adaptive radio's calibration log.
 * The device decides; this page only reports what it decided and why, and can ask for a run now
 * (`POST /api/wifi/calibrate`, which the device still gates: clients active, a scan on the air, the daily limit).
 * A device without the feature answers `enabled: false` and the page says so; a preview build (no device) shows nothing.
 */
import { createSignal } from 'solid-js';
import { fetchJson } from './api';
import type { CalView } from './wifiCalibrationText';

export * from './wifiCalibrationText';

export const [calView, setCalView] = createSignal<CalView | null>(null);

async function read(): Promise<void> {
  try {
    setCalView(await fetchJson<CalView>('/api/wifi/calibration?n=8'));
  } catch {
    /* preview build or an older device without the endpoint: show nothing */
  }
}

let timer: ReturnType<typeof setInterval> | null = null;
export function startCalibration(): void {
  if (timer) return;
  void read();
  timer = setInterval(() => void read(), 30_000);
}
export function refreshCalibration(): void {
  void read();
}
