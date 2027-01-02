/**
 * WifiCalibration — "Channel calibration" (ADR 0073, gap G56): when the device re-checks its Wi-Fi channel, what it
 * decided and why (GET /api/wifi/calibration), and "Check now" (POST /api/wifi/calibrate). Honest by construction:
 * nothing in a preview build, a plain note when the device runs without the feature, and the device's own words for
 * every decision — including that airtime is estimated, not measured, on this radio.
 */
import { type Component, For, Show, createSignal, onMount } from 'solid-js';
import { calView, startCalibration, refreshCalibration, windowLabel, recordText } from '../store/wifiCalibration';
import { post } from '../store/actions';
import { approve } from '../store/approve';
import Answer from './Answer';
import { refusedText } from '../store/refused';

const WifiCalibration: Component = () => {
  onMount(startCalibration);
  const [msg, setMsg] = createSignal('');
  const [busy, setBusy] = createSignal(false);
  const run = async () => {
    const a = await approve({
      title: 'Check the Wi-Fi channel now?',
      body: 'The device listens on a few other channels for under a second. If one is clearly better, it moves there at once, also while devices are in use: they leave the Wi-Fi and join again by themselves. It moves at most once a day.',
      confirm: 'Check now',
      reason: { default: 'check the Wi-Fi channel' },
    });
    if (!a) { setMsg('Cancelled.'); return; }
    setBusy(true); setMsg('');
    try {
      const o = await post<{ ok: boolean; note?: string; refused?: string }>('/api/wifi/calibrate', { reason: a.reason.trim() });
      setMsg(o.ok ? 'Queued. The result appears below.' : refusedText(o.refused));
      setTimeout(refreshCalibration, 3000);
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally { setBusy(false); }
  };
  return (
    <Show when={calView()}>
      {(v) => (
        <div class="pcard" role="status" aria-label="Channel calibration">
          <p class="l0-label">Channel calibration</p>
          <Show when={v().enabled} fallback={<p class="l0-card-sub" style={{ margin: 0 }}>This device keeps the channel it chose at start-up (automatic re-checks are not enabled on this build).</p>}>
            <p class="l0-card-sub" style={{ margin: 0 }}>
              {v().window ? windowLabel(v().window!) : ''} — skipped while devices are busy. Channel quality is estimated from
              neighbouring networks; this radio cannot measure airtime directly.
            </p>
            <Show when={(v().calibration?.records.length ?? 0) > 0} fallback={<p class="pcard-note" style={{ margin: 0 }}>No check has run since start-up.</p>}>
              <For each={v().calibration!.records.slice(0, 5)}>
                {(r) => (
                  <p class={r.outcome && r.outcome.result !== 'committed' ? 'plan-diff-warn' : 'pcard-note'} style={{ margin: 0 }}>
                    {new Date(r.at * 1000).toLocaleString()} · {recordText(r)}
                  </p>
                )}
              </For>
            </Show>
            <div style={{ display: 'inline-flex', 'flex-direction': 'column', gap: 'var(--hp-space-8)' }}>
              <button class="hp-btn" disabled={busy() || v().busy} onClick={() => void run()}>{v().busy ? 'Checking…' : 'Check now'}</button>
              <Answer text={msg()} style={{ margin: 0 }} />
            </div>
          </Show>
        </div>
      )}
    </Show>
  );
};

export default WifiCalibration;
