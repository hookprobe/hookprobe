/**
 * DeviceHealthApp — Administration → Device health (`/admin/health`): why the device last started and what it
 * repaired by itself, from GET /api/recoveries, plus the last crash and memory use from the shared /api/health
 * read and the hardware found from the shared /api/capabilities read (store/deviceHealth.ts). A word this page
 * does not know is shown as the device wrote it.
 */
import { type Component, For, Show, onMount } from 'solid-js';
import AppShell from './AppShell';
import { ago } from './LanAccessBlocked';
import { substrate } from '../store/mock';
import { healthChecked } from '../store/health';
import { deviceHealth, deviceHardware } from '../store/deviceHealth';
import { formatBytes } from '../store/api';
import { recoveriesView, recoveriesState, refreshRecoveries, type Recovery, type PartLoad } from '../store/recoveries';

const REASON: Record<string, string> = {
  'power-on': 'The device was powered on.',
  watchdog: 'A watchdog reset the device, and no record says why.',
  'kernel-panic': 'The device restarted after the kernel stopped on an internal error (panic).',
  'kernel-fault': 'The device restarted after a kernel fault.',
  'self-heal-reset': 'The device restarted itself to repair a fault.',
  'owner-reboot': 'The owner restarted the device.',
  'ota-trial': 'The device restarted to try an OS update.',
  'ota-revert': 'The device restarted to go back to the earlier OS version.',
  'factory-reset': 'The device restarted for a factory reset.',
  'config-revert': 'The device restarted to go back to the earlier configuration.',
  planned: 'The device restarted on purpose, and no further reason was recorded.',
};
const PART: Record<string, string> = {
  'el0-wifi': 'Wi-Fi service', 'el0-wpa': 'Wi-Fi sign-in service (WPA)', 'el0-tlshost': 'Secure web server (TLS)',
  'el0-lansvc': 'Local network services', wifi: 'Wi-Fi link', 'el0-neuro': 'On-device model server', 'el0-harness': 'Model harness',
};
const KIND: Record<string, string> = {
  exception: 'it crashed', 'budget-overrun': 'it took too long on a request', 'init-refused': 'it failed to start',
  complaint: 'another part reported a fault in it', probe: 'it failed a health check', planned: 'it was restarted on purpose',
};
const OUTCOME: Record<string, string> = {
  recovered: 'Recovered', escalated: 'Not recovered; a stronger repair took over', failed: 'Not recovered; the device gave up',
};

const Repairs: Component<{ list: Recovery[]; total?: number; pending: string; when: (r: Recovery) => string }> = (p) => (
  <>
    <For each={p.list}>{(r) => (
      <span class="prow">
        <span>{PART[r.component] ?? r.component}: {KIND[r.kind] ?? r.kind}{r.repeats > 1 ? ` · repeats: ${r.repeats}` : ''}</span>
        <span class={r.outcome === 'recovered' ? '' : 'cfg-refused'}>{r.outcome === 'pending' ? p.pending : OUTCOME[r.outcome] ?? r.outcome} · {p.when(r)}</span>
      </span>
    )}</For>
    <Show when={typeof p.total === 'number' && p.total > p.list.length}>
      <p class="pcard-note" style={{ margin: 0 }}>The device recorded {p.total} repairs and lists {p.list.length} of them here.</p>
    </Show>
  </>
);

const said = (v: string | number | undefined, unit = '') => (v === undefined ? 'not reported' : `${v}${unit}`);
const size = (v: number | undefined) => (v === undefined ? 'not reported' : formatBytes(v));

const used = (us: number) => (us < 1000 ? `${us} µs` : `${Number((us / 1000).toFixed(1))} ms`);
const peak = (c: PartLoad) => {
  if (typeof c.peak_us !== 'number') return 'Most used: not reported';
  if (c.budget_ms === 0) return `Most used: ${used(c.peak_us)} · no limit is set`;
  if (typeof c.budget_ms !== 'number') return `Most used: ${used(c.peak_us)} · limit not reported`;
  const pct = c.peak_us / (c.budget_ms * 10);
  const share = c.peak_us > 0 && pct < 1 ? 'less than 1%' : `${Math.floor(pct)}%`;
  return `Most used: ${used(c.peak_us)}, ${share} of the ${c.budget_ms} ms limit`;
};
const held = (n: number | undefined) =>
  n === undefined ? 'Held back: not reported' : n > 0 ? `Held back in ${n} ${n === 1 ? 'window' : 'windows'}` : '';

const DeviceHealthApp: Component = () => {
  onMount(() => { void refreshRecoveries(); });
  const noDevice = () => healthChecked() && !substrate();
  const view = () => (noDevice() ? null : recoveriesView());
  const missing = () => (noDevice() ? 'No device is answering, so there is nothing to show.' : recoveriesState() === 'unknown' ? 'Reading from the device…' : 'Not reported');
  const reason = () => view()?.last_boot?.reason;
  const health = () => (noDevice() ? null : deviceHealth());
  const healthMissing = () => (noDevice() ? 'No device is answering, so there is nothing to show.' : 'Reading from the device…');
  const hardware = () => (noDevice() ? null : deviceHardware());
  const hardwareMissing = () =>
    noDevice() ? 'No device is answering, so there is nothing to show.' : deviceHardware() === undefined ? 'Reading from the device…' : 'Not reported';
  const notRunning = (found?: number, running?: number) => (found === undefined || running === undefined ? 0 : Math.max(0, found - running));
  const since = (r: Recovery) => {
    const now = view()?.now_ms;
    return typeof now === 'number' && typeof r.t_detect_ms === 'number' ? ago(Math.floor(Math.max(0, now - r.t_detect_ms) / 1000)) : 'time not recorded';
  };
  // the earlier boot's clock cannot be compared with this one's, so its times count from its own start
  const afterStart = (r: Recovery) =>
    typeof r.t_detect_ms === 'number' ? `${ago(Math.floor(r.t_detect_ms / 1000)).replace(/ ago$/, '')} after that start` : 'time not recorded';

  return (
    <AppShell path="/admin/identity">
      <main class="pro-main" aria-label="Device health">
        <div class="pro-head">
          <div>
            <p class="pro-crumb"><a href="/admin/identity">Administration</a> / Device health</p>
            <h1 class="pro-title">Device health</h1>
            <p class="pro-sub">Why the device last started, and what it repaired by itself, as this device reports it.</p>
          </div>
        </div>

        <div class="pcard" aria-label="Why the device last started">
          <p class="l0-label">Why the device last started</p>
          <Show when={reason()} fallback={<p class="pcard-note" style={{ margin: 0 }}>{missing()}</p>}>
            <span class="cfg-big">{REASON[reason()!] ?? reason()}</span>
          </Show>
          <Show when={view()?.last_boot?.detail}>
            <p class="pcard-note" style={{ margin: 0, 'overflow-wrap': 'anywhere' }}>Detail: {view()!.last_boot!.detail}</p>
          </Show>
        </div>

        <div class="pcard" aria-label="Last crash">
          <p class="l0-label">Last crash</p>
          <Show when={health()} fallback={<p class="pcard-note" style={{ margin: 0 }}>{healthMissing()}</p>}>{(h) => (
            <>
              <Show when={h().lastCrash} fallback={<p class="pcard-note" style={{ margin: 0 }}>{h().lastCrash === null ? 'The start before this one did not end in a crash.' : 'Not reported'}</p>}>{(c) => (
                <>
                  <span class="cfg-big">Kind: {said(c().kind)}</span>
                  <p class="pcard-note" style={{ margin: 0, 'overflow-wrap': 'anywhere' }}>Message: {c().message === '' ? 'none was recorded' : said(c().message)}</p>
                  <details>
                    <summary class="pcard-note" style={{ cursor: 'pointer' }}>Details</summary>
                    <span class="prow"><span>ESR</span><span>{said(c().esr)}</span></span>
                    <span class="prow"><span>ELR</span><span>{said(c().elr)}</span></span>
                    <span class="prow"><span>FAR</span><span>{said(c().far)}</span></span>
                  </details>
                </>
              )}</Show>
              <Show when={h().crashesInARow !== 0}>
                <p class="pcard-note" style={{ margin: 0 }}>Crashes in a row: {said(h().crashesInARow)}. Wait before the device started again: {said(h().waitedS, ' s')}.</p>
              </Show>
            </>
          )}</Show>
        </div>

        <div class="pcard" aria-label="Memory">
          <p class="l0-label">Memory</p>
          <Show when={health()} fallback={<p class="pcard-note" style={{ margin: 0 }}>{healthMissing()}</p>}>{(h) => (
            <>
              <span class="cfg-big">Memory pressure: {said(h().pressurePct, '%')}</span>
              <span class="prow"><span>Heap</span><span>{size(h().heapUsed)} used of {size(h().heapCap)}</span></span>
              <span class="prow"><span>Pages</span><span>{size(h().framesUsed)} used of {size(h().framesCap)}</span></span>
              <p class={h().underPressure ? 'pcard-note cfg-refused' : 'pcard-note'} style={{ margin: 0 }}>
                {h().underPressure === undefined ? 'Under pressure: not reported' : h().underPressure ? 'The device is under memory pressure.' : 'The device is not under memory pressure.'}
              </p>
            </>
          )}</Show>
        </div>

        <div class="pcard" aria-label="Hardware the device found">
          <p class="l0-label">Hardware the device found</p>
          <Show when={hardware()} fallback={<p class="pcard-note" style={{ margin: 0 }}>{hardwareMissing()}</p>}>{(hw) => (
            <>
              <span class="prow"><span>Memory</span><span>{size(hw().ramBytes)}</span></span>
              <span class="prow"><span>Processor cores running</span><span>{said(hw().coresRunning)} of {said(hw().coresFound)} found</span></span>
              <Show when={notRunning(hw().coresFound, hw().coresRunning)}>{(n) => (
                <p class="pcard-note cfg-refused" style={{ margin: 0 }}>
                  Fewer cores are running than the device found: {n()} {n() === 1 ? 'is' : 'are'} not running.
                </p>
              )}</Show>
              <Show when={hw().lowerBound}>
                <p class="pcard-note" style={{ margin: 0 }}>The list the device read was cut off, so there may be more than is shown here.</p>
              </Show>
            </>
          )}</Show>
        </div>

        <div class="pcard" aria-label="How busy each protected part is">
          <p class="l0-label">How busy each protected part is (most in one window since the start)</p>
          <Show when={view()?.cpu} fallback={<p class="pcard-note" style={{ margin: 0 }}>{missing()}</p>}>{(parts) => (
            <Show when={parts().length > 0} fallback={<p class="pcard-note" style={{ margin: 0 }}>The device lists no parts.</p>}>
              <For each={parts()}>{(c) => (
                <span class="prow">
                  <span>{PART[c.component] ?? c.component}</span>
                  <span>
                    {peak(c)}{typeof c.window_ms === 'number' ? ` (window: ${c.window_ms} ms)` : ''}
                    <Show when={held(c.throttled_windows)}> · <span class={c.throttled_windows ? 'cfg-refused' : ''}>{held(c.throttled_windows)}</span></Show>
                  </span>
                </span>
              )}</For>
              <Show when={parts().every((c) => c.throttled_windows === 0)}>
                <p class="pcard-note" style={{ margin: 0 }}>No part was held back since the start.</p>
              </Show>
            </Show>
          )}</Show>
        </div>

        <div class="pcard" aria-label="Repairs since this start">
          <p class="l0-label">Repairs since this start (newest first)</p>
          <Show when={view()?.recoveries} fallback={<p class="pcard-note" style={{ margin: 0 }}>{missing()}</p>}>{(list) => (
            <Show when={list().length > 0 || view()!.total} fallback={<p class="pcard-note" style={{ margin: 0 }}>Nothing had to be repaired since the start.</p>}>
              <Repairs list={list()} total={view()!.total} pending="Not recovered yet" when={since} />
            </Show>
          )}</Show>
        </div>

        <div class="pcard" aria-label="Repairs in the boot before">
          <p class="l0-label">Repairs in the boot before (newest first)</p>
          <Show when={view()?.previous_boot?.recoveries} fallback={<p class="pcard-note" style={{ margin: 0 }}>{view()?.previous_boot === null ? 'No repairs from the boot before were kept.' : missing()}</p>}>{(list) => (
            <Show when={list().length > 0 || view()!.previous_boot!.total} fallback={<p class="pcard-note" style={{ margin: 0 }}>Nothing had to be repaired in the boot before.</p>}>
              <Repairs list={list()} total={view()!.previous_boot!.total} pending="Still open at the last record" when={afterStart} />
            </Show>
          )}</Show>
        </div>
      </main>
    </AppShell>
  );
};

export default DeviceHealthApp;
