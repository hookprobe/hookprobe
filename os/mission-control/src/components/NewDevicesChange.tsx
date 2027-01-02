// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * NewDevicesChange — My Network: change what happens to a device that has never been here (D-01). Three steps: choose,
 * tick the devices that are known now, and read the plan that the device itself has made of it (its dry run). Only
 * Approve writes: the approvals first and the setting last, so nobody at home is cut off by a power cut between them.
 */
import { type Component, For, Show, createSignal } from 'solid-js';
import { whyFailed } from '../store/actions';
import { applyNewDevices, newDevices, previewNewDevices, verifyNewDevices } from '../store/newDevices';
import { ownerRules } from '../store/ownerRules';
import { APPROVE_MAX, firstTicks, planLines, planWarnings, refusedBecause, restartText, type KnownDevice, type NewDevicesAnswer, type NewSetting } from '../store/newDevicesPlan';
import PlanDiff from './PlanDiff';

const CHOICES: { value: NewSetting; label: string; means: string }[] = [
  { value: 'full', label: 'Full access', means: 'At once, and without asking you: the internet, and from the Wi-Fi also your other devices and Mission Control.' },
  { value: 'internet_only', label: 'Internet only, until you approve it', means: 'No other local devices and no Mission Control. Good for guests.' },
  { value: 'quarantine', label: 'Quarantine, until you approve it', means: 'It gets an address and DNS answers, and nothing else. The strictest choice.' },
];

const NewDevicesChange: Component<{ nameOf: (mac: string) => string | undefined; onChanged?: () => void; onClose: () => void }> = (props) => {
  const [want, setWant] = createSignal<NewSetting>();
  const [known, setKnown] = createSignal<NewDevicesAnswer>();
  const [ticks, setTicks] = createSignal<Set<string>>(new Set());
  const [plan, setPlan] = createSignal<NewDevicesAnswer>();
  const [asking, setAsking] = createSignal(false);
  const [error, setError] = createSignal('');
  let asked = 0;

  const name = (d: KnownDevice) => { const n = props.nameOf(d.mac); return n && n !== d.ip ? `${n} (${d.ip})` : `${d.ip} (${d.mac})`; };
  const choosable = () => (known()?.devices ?? []).filter((d) => d.state === 'new');
  const waiting = () => (known()?.devices ?? []).filter((d) => d.state === 'held').length;

  /** Ask the device. An answer that comes after a newer question is dropped. */
  const ask = async (value: NewSetting, macs: string[], then: (a: NewDevicesAnswer) => void) => {
    const mine = ++asked;
    setAsking(true); setError(''); setPlan(undefined);
    try {
      const a = await previewNewDevices(value, macs);
      if (mine === asked) then(a);
    } catch (e) {
      if (mine === asked) setError(whyFailed(e));
    } finally {
      if (mine === asked) setAsking(false);
    }
  };
  const choose = (value: NewSetting) => {
    setWant(value); setKnown(undefined);
    void ask(value, [], (a) => { if (value === 'full') setPlan(a); else { setTicks(firstTicks(a)); setKnown(a); } });
  };
  const tick = (mac: string, on: boolean) => setTicks((s) => { const t = new Set(s); if (on) t.add(mac); else t.delete(mac); return t; });
  const back = () => { setPlan(undefined); if (want() === 'full') setWant(undefined); };

  return (
    <div class="l0-card-line" data-new-devices-change>
      <Show when={!plan()}>
        <fieldset style={{ border: 0, margin: 0, padding: 0 }}>
          <legend class="l0-card-sub">A device that has never been here gets:</legend>
          <For each={CHOICES}>{(c) => (
            <label class="approve-check" style={{ 'align-items': 'flex-start' }}>
              <input type="radio" name="new-devices" value={c.value} checked={(want() ?? newDevices()?.setting) === c.value}
                onChange={() => { if (c.value === newDevices()?.setting) { asked++; setAsking(false); setWant(undefined); setKnown(undefined); setError(''); } else choose(c.value); }} />
              <span>{c.label}{c.value === newDevices()?.setting ? ' (now)' : ''}<br /><span class="l0-card-sub">{c.means}</span></span>
            </label>
          )}</For>
        </fieldset>
        <Show when={known()}>
          <fieldset style={{ border: 0, margin: 0, padding: 0 }}>
            <legend class="l0-card-sub">{choosable().length ? 'These devices have no zone of their own yet. Tick the ones that keep full access.' : 'Every device that is known now has a zone of its own already, so none has to be approved.'}</legend>
            <For each={choosable()}>{(d) => (
              <label class="approve-check">
                <input type="checkbox" checked={ticks().has(d.mac)} disabled={d.asker} onChange={(e) => tick(d.mac, e.currentTarget.checked)} />
                <span style={{ 'overflow-wrap': 'anywhere' }}>{name(d)}{d.asker ? ', the device that you are using' : ''}{d.active ? '' : ', not connected now'}{d.private_mac ? ', private address' : ''}</span>
              </label>
            )}</For>
          </fieldset>
          <Show when={waiting() > 0}><p class="l0-card-sub">A device that is isolated or in Quarantine cannot be approved here. Open it in the list and move it to a zone.</p></Show>
          <Show when={ticks().size > APPROVE_MAX}><p class="plan-diff-warn" role="alert">At most {APPROVE_MAX} devices fit into one step, and {ticks().size} are ticked. Move some of them to a zone first: they are not new after that.</p></Show>
        </Show>
        <Show when={asking()}><p class="l0-card-sub" role="status">Asking the device what this would change…</p></Show>
        <Show when={error()}><p class="plan-diff-warn" role="alert">{error()}</p></Show>
        <div class="l0-card-foot">
          <Show when={known()}>
            <button class="hp-btn hp-btn--primary" disabled={asking() || ticks().size > APPROVE_MAX} onClick={() => void ask(want()!, [...ticks()], setPlan)}>Show what would change</button>
          </Show>
          <button class="hp-btn" onClick={props.onClose}>Close</button>
        </div>
      </Show>
      <Show when={plan()} keyed>{(p) => {
        const macs = (p.devices ?? []).filter((d) => d.approve && d.state === 'new').map((d) => d.mac);
        return (
          <>
            <PlanDiff
              title="What happens to new devices"
              lines={planLines(p, name)}
              warnings={ownerRules()?.persistent === false && p.after !== 'full' ? [...planWarnings(p), restartText(false)] : planWarnings(p)}
              approveLabel="Approve"
              disabledReason={p.would_refuse ? refusedBecause(p.would_refuse) : undefined}
              onApprove={() => applyNewDevices(p.after, macs)}
              watch={verifyNewDevices(p.after, macs, props.onChanged)}
              onReject={back}
            />
            <div class="l0-card-foot">
              <Show when={p.would_refuse}><button class="hp-btn" onClick={back}>Back</button></Show>
              <button class="hp-btn" onClick={props.onClose}>Close</button>
            </div>
          </>
        );
      }}</Show>
    </div>
  );
};

export default NewDevicesChange;
