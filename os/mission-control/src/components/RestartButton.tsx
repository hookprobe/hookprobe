/**
 * RestartButton — "Restart now" (POST /api/reboot, gap G49): reason + owner key re-authentication,
 * like every permanent change. The device answers before it restarts (2 s later); staged signed
 * configuration applies on the way up. A device without the endpoint, or a refusal, is said plainly.
 */
import { type Component, Show, createSignal } from 'solid-js';
import { post } from '../store/actions';
import { approve } from '../store/approve';
import Answer from './Answer';
import { refusedText } from '../store/refused';

const RestartButton: Component<{ sample?: boolean; primary?: boolean; label?: string }> = (props) => {
  const [msg, setMsg] = createSignal('');
  const [busy, setBusy] = createSignal(false);
  const run = async () => {
    const a = await approve({ title: 'Restart the device?', body: 'The network is down for about a minute while it restarts.', confirm: 'Restart', destructive: true, reason: { default: 'apply staged configuration' }, key: {} });
    if (!a) { setMsg('Cancelled.'); return; }
    const reason = a.reason, key = a.key;
    setBusy(true); setMsg('');
    try {
      const o = await post<{ ok: boolean; note?: string; refused?: string }>('/api/reboot', { reason: reason.trim(), permanent: 'true', owner_key: key });
      setMsg(o.ok ? `Restarting: ${o.note ?? 'the device restarts in a few seconds'}. This page reconnects when it is back.`
        : /HTTP 404/.test(o.refused ?? '') ? 'This device cannot be restarted from Mission Control yet. Power-cycle it instead.'
        : refusedText(o.refused));
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally { setBusy(false); }
  };
  return (
    <div style={{ display: 'inline-flex', 'flex-direction': 'column', gap: 'var(--hp-space-8)' }}>
      <button class={`hp-btn${props.primary ? ' hp-btn--primary' : ''}`} disabled={props.sample || busy()} onClick={() => void run()}>{props.label ?? 'Restart now'}</button>
      <Show when={props.sample}><span class="gate-reason">Preview: on a device this restarts it (device password).</span></Show>
      <Answer text={msg()} style={{ margin: 0 }} />
    </div>
  );
};

export default RestartButton;
