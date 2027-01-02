/**
 * ProtectApp — Protect (`/protect/firewall`): response and posture (wireframe "Protect";
 * requirements doc §6). Built on what heqk actually enforces:
 *
 *   header        the device's own enforcement policy (ADR 0023: observe by default)
 *   Rules         ADR 0055 owner rules (effective / shadowed by a pinned signed line); add a domain
 *                 block / allow or remove a rule through the plan-as-diff flow (dry run → owner key
 *                 → read-back verify); "Remove all owner rules" is ADR 0055 D7/D8 revoke-all, same flow
 *   Enforcement   who the device acts against right now (/api/enforcement, all self-reverting) and
 *                 the time-bounded actions in force (/api/actions) with End now
 *   Policies      the signed IOC pack and DEVICES.TXT, recent refused writes, inline segmentation
 *                 (gated on `openvswitch`)
 *
 * Per-segment fail-open / fail-closed (board "Protect"): a greyed card with the reason. The device does not report
 * its fail mode, and a control that cannot be read back must not be offered as if it worked.
 */
import { type Component, For, Show, createSignal, onCleanup, onMount } from 'solid-js';
import { substrate } from '../store/mock';
import { CAMERA } from '../store/sampleClock';
import { healthChecked } from '../store/health';
import { actionsView, protectiveActions, refreshActions, revokeAction } from '../store/actions';
import { devices, readDevices } from '../store/obsLive';
import { targetText } from '../store/deviceNames';
import { ownerRules, refreshOwnerRules, noEffect, lanExceptions, refreshLanExceptions, KIND_LABEL, NEW_DEVICES_KIND, type OwnerChange, type OwnerKind, type OwnerRule } from '../store/ownerRules';
import { csvFile } from '../store/csv';
import { download } from '../store/signing';
import { enforcement, intel, refreshProtect } from '../store/protectLive';
import AppShell from './AppShell';
import Drawer from './Drawer';
import Gate from './Gate';
import LanAccessBlocked from './LanAccessBlocked';
import LanBetweenDevices from './LanBetweenDevices';
import OwnerChangePlan from './OwnerChangePlan';
import RefusedFrames from './RefusedFrames';
import RevokeAllPlan from './RevokeAllPlan';
import PlanDiff from './PlanDiff';
import Answer from './Answer';

type Tab = 'rules' | 'enforcement' | 'policies';
/** 50 and 100 ports (`ratelimit.rs`): the device drops the attempts of a source in either state, so both say the same. */
const STATE: Record<string, string> = { rate_limited: 'Held back', quarantined: 'Held back' };

const SAMPLE_RULES = [
  { seq: 1, kind: 'shield_block', target: 'bad-site.example', value: 'block', effective: true, shadowed_by: null },
  { seq: 2, kind: 'device_policy', target: '02:00:00:00:00:42', value: 'quarantine', effective: true, shadowed_by: null },
  { seq: 3, kind: 'shield_allow', target: 'bank.example', value: 'allow', effective: true, shadowed_by: null },
];

function saveRules(list: OwnerRule[]): void {
  const head = ['kind', 'target', 'value', 'in effect', 'what decides instead'];
  const rows = list.map((r) => [KIND_LABEL[r.kind] ?? r.kind, r.target, r.value, r.effective ? 'yes' : 'no', r.shadowed_by ? noEffect(r.shadowed_by) : '']);
  download(`hookprobe-rules-${new Date().toISOString().slice(0, 10)}.csv`, csvFile(head, rows), 'text/csv');
}

const ProtectApp: Component = () => {
  const [tab, setTab] = createSignal<Tab>('rules');
  const [change, setChange] = createSignal<OwnerChange | null>(null);
  const [adding, setAdding] = createSignal(false);
  const [revokingAll, setRevokingAll] = createSignal(false);
  const [newKind, setNewKind] = createSignal<OwnerKind>('shield_block');
  const [newDomain, setNewDomain] = createSignal('');
  const [msg, setMsg] = createSignal('');

  onMount(() => {
    const tick = () => { void refreshProtect(); void refreshActions(); void refreshOwnerRules(); void refreshLanExceptions(); };
    tick();
    void readDevices();
    const t = setInterval(tick, 10_000);
    onCleanup(() => clearInterval(t));
  });

  const sample = () => healthChecked() && !substrate();
  const rules = () => (sample() ? SAMPLE_RULES : ownerRules()?.rules ?? []);
  const sources = () => (sample()
    ? [{ ip: '203.0.113.9', state: 'rate_limited' as const, reason: 'port scan', distinct_ports: 64, established: 0, expires_in_s: 8 }]
    : (enforcement()?.sources ?? []).filter((s) => s.state !== 'watching'));
  /** Every source with an answered connection in the last seconds stands in the device's list: counted for the scan rule, and nothing more. */
  const counted = () => (sample() ? 0 : enforcement()?.sources.filter((s) => s.state === 'watching').length ?? 0);
  const active = () => (sample()
    ? [{ id: 1, kind: 'isolate', target: 'Kitchen camera', expires_in_s: CAMERA.isolationLeft }]
    : protectiveActions());
  const policy = () => (sample()
    ? 'observe by default; only a confirmed scan, a malformed frame, an L1/L2 flood or resource exhaustion is acted on, and every action self-reverts (ADR 0023)'
    : enforcement()?.policy ?? '');
  const validDomain = () => /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(newDomain().trim());

  const closeDrawer = () => { setChange(null); setAdding(false); setRevokingAll(false); setNewDomain(''); void refreshOwnerRules(); };
  const anythingToRevoke = () => rules().length > 0 || (lanExceptions() ?? 0) > 0;

  return (
    <AppShell path="/protect/firewall">
      <main class="pro-main" aria-label="Protect">
        <div class="pro-head">
          <div>
            <h1 class="pro-title">Protect</h1>
            <p class="pro-sub">Response and posture{substrate() ? ' · live from this device' : ''}</p>
          </div>
          <div class="l0-head-actions">
            <button class="hp-btn hp-btn--primary" onClick={() => setAdding(true)}>+ Rule</button>
          </div>
        </div>

        <Show when={policy()}>
          <div class="pcard" style={{ 'flex-direction': 'row', 'align-items': 'center', gap: '12px', 'flex-wrap': 'wrap' }}>
            <span class="l0-label">Enforcement policy</span>
            <span class="l0-card-sub" style={{ flex: '1 1 320px' }}>{policy().charAt(0).toUpperCase() + policy().slice(1)}. A legitimate connection always passes.</span>
          </div>
        </Show>

        <div class="tabs" role="tablist" aria-label="Protect views">
          <For each={[['rules', 'Rules'], ['enforcement', 'Enforcement & isolation'], ['policies', 'Policies']] as [Tab, string][]}>{([t, label]) => (
            <button class="tab" role="tab" aria-selected={tab() === t} onClick={() => setTab(t)}>{label}</button>
          )}</For>
        </div>
        <Answer text={msg()} />

        <Show when={tab() === 'rules'}>
          <div class="l0-table-wrap">
            <table class="l0-table obs-table">
              <thead><tr><th scope="col">#</th><th scope="col">Rule</th><th scope="col">Target</th><th scope="col">Result</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
              <tbody>
                <Show when={rules().length > 0} fallback={<tr><td colSpan={5} class="l0-muted">{sample() || ownerRules() ? 'No owner rules. The signed baseline applies as shipped.' : 'Checking…'}</td></tr>}>
                  <For each={rules()}>{(r) => (
                    <tr>
                      <td class="l0-num" style={{ 'font-weight': 400 }}>{r.seq}</td>
                      <td>{KIND_LABEL[r.kind] ?? r.kind}{r.kind === 'device_policy' || r.kind === 'shield_profile' ? ` → ${r.value}` : r.kind === NEW_DEVICES_KIND ? ` → ${r.value.replace('_', ' ')}` : ''}</td>
                      <td style={{ 'overflow-wrap': 'anywhere' }}>{r.kind === NEW_DEVICES_KIND ? 'Every device without a rule' : r.target}</td>
                      <td>{r.effective ? <span class="go-state--up">Effective</span> : <span class="go-state--down">No effect: {noEffect(r.shadowed_by)}</span>}</td>
                      <td><Show when={r.kind !== NEW_DEVICES_KIND} fallback={<a class="hp-btn" style={{ display: 'inline-flex', 'align-items': 'center' }} href="/network/zones">Change</a>}>
                        <button class="hp-btn" disabled={sample()} title={sample() ? 'Preview: no device is answering' : undefined} onClick={() => setChange({ op: 'remove', kind: r.kind as OwnerKind, target: r.target })}>Remove</button>
                      </Show></td>
                    </tr>
                  )}</For>
                </Show>
              </tbody>
            </table>
          </div>
          <p class="pcard-note">
            Owner rules sit on top of the signed baseline and are kept in the device's sealed journal
            {sample() ? '.' : ownerRules() ? (ownerRules()!.persistent ? ` (${ownerRules()!.journal.records} records).` : ' — this device has no persistent journal, so they last until restart.') : '.'}
            {' '}A rule pinned by a signed DEVICES.TXT line is recorded but does not take effect.
          </p>
          <Show when={!sample() && rules().length > 0}>
            <div>
              <button class="hp-btn" onClick={() => saveRules(rules())}>Save {rules().length} rule{rules().length === 1 ? '' : 's'} as CSV</button>
              <p class="pcard-note">For your records. The device cannot load this file.</p>
            </div>
          </Show>
          <div>
            <button class="hp-btn" disabled={sample() || !anythingToRevoke()}
              title={sample() ? 'Preview: no device is answering' : ownerRules() && !anythingToRevoke() ? 'No owner rules or LAN-access exceptions to remove' : undefined}
              onClick={() => setRevokingAll(true)}>Remove all owner rules…</button>
          </div>
        </Show>

        <Show when={tab() === 'enforcement'}>
          <div class="bento">
            <section class="pcard span-6" aria-label="Sources of a port scan">
              <p class="l0-label">Sources of a port scan · {sample() || enforcement() ? sources().length : '—'}</p>
              <Show when={sources().length > 0} fallback={<p class="pcard-note">{sample() || enforcement() ? 'None now.' : 'Checking…'}</p>}>
                <For each={sources()}>{(s) => (
                  <span class="prow"><span>{s.ip} · {s.reason} ({s.distinct_ports} ports)</span><span>{STATE[s.state] ?? s.state} · {s.expires_in_s < 60 ? `${s.expires_in_s} s` : `${Math.ceil(s.expires_in_s / 60)} min`}</span></span>
                )}</For>
              </Show>
              <Show when={counted() > 0}><p class="pcard-note">{counted() === 1 ? '1 other address is' : `${counted()} other addresses are`} only counted for this rule. Nothing is done to {counted() === 1 ? 'it' : 'them'}.</p></Show>
              <p class="pcard-note">Every entry reverts on its own; nothing here needs to be undone by hand. The device also limits a source that opens too many connections at once, and holds back the busiest source when it runs short of computing power. This list does not show those.</p>
            </section>
            <section class="pcard span-6" aria-label="Actions in force">
              <p class="l0-label">Isolation and other actions in force · {sample() || actionsView() ? active().length : '—'}</p>
              <Show when={active().length > 0} fallback={<p class="pcard-note">{sample() || actionsView() ? 'No temporary actions in force.' : 'Checking…'}</p>}>
                <For each={active()}>{(a) => (
                  <span class="prow" style={{ 'align-items': 'center' }}>
                    <span style={{ 'overflow-wrap': 'anywhere' }}>{a.kind.replace('_', ' ')} · {targetText(devices(), a.target)}</span>
                    <span style={{ display: 'flex', gap: '8px', 'align-items': 'center' }}>
                      {a.expires_in_s ? `${Math.ceil(a.expires_in_s / 60)} min left` : 'in force'}
                      <button class="hp-btn" style={{ 'min-height': '32px' }} disabled={sample()} title={sample() ? 'Preview: no device is answering' : undefined}
                        onClick={async () => setMsg(await revokeAction(a, targetText(devices(), a.target)))}>End now</button>
                    </span>
                  </span>
                )}</For>
              </Show>
            </section>
            <LanAccessBlocked />
            <LanBetweenDevices />
            <RefusedFrames />
          </div>
        </Show>

        <Show when={tab() === 'policies'}>
          <div class="bento">
            <section class="pcard span-6" aria-label="Threat intelligence pack">
              <p class="l0-label">Threat-intel pack</p>
              <Show when={!sample()} fallback={<p class="l0-card-sub">IOC.TXT · signed · generation 7 · 12,400 addresses · 3,210 domains · detect-only</p>}>
                <Show when={intel()} fallback={<p class="pcard-note">Not reported.</p>}>
                  <p class="l0-card-sub">{intel()!.ioc.file === 'loaded' ? `${intel()!.ioc.signed ? 'Signed' : 'Unsigned'} · generation ${intel()!.ioc.generation} · ${intel()!.ioc.ipv4_prefixes.toLocaleString()} address ranges · ${intel()!.ioc.domains.toLocaleString()} domains · ${intel()!.ioc.mode}` : `No pack ${intel()!.ioc.file === 'refused' ? '(refused: bad signature)' : 'loaded'}`}</p>
                </Show>
              </Show>
            </section>
            <section class="pcard span-6" aria-label="Device policy file">
              <p class="l0-label">Device policy (DEVICES.TXT)</p>
              <Show when={!sample()} fallback={<p class="l0-card-sub">Signed · generation 3 · 14 devices · 1 quarantined</p>}>
                <Show when={intel()} fallback={<p class="pcard-note">Not reported.</p>}>
                  <p class="l0-card-sub">{intel()!.devices.file === 'loaded' ? `${intel()!.devices.signed ? 'Signed' : 'Unsigned'} · generation ${intel()!.devices.generation} · ${intel()!.devices.entries} devices · internet-only ${intel()!.devices.denied.internet_only} · local-only ${intel()!.devices.denied.lan_only} · quarantined ${intel()!.devices.denied.quarantine}` : 'No device policy file loaded: every device has full access unless an owner rule says otherwise.'}</p>
                </Show>
              </Show>
            </section>
            <section class="pcard span-6" aria-label="Refused writes">
              <p class="l0-label">Recently refused changes</p>
              <Show when={(ownerRules()?.refused.length ?? 0) > 0} fallback={<p class="pcard-note">{sample() || ownerRules() ? 'None.' : 'Checking…'}</p>}>
                <For each={ownerRules()!.refused.slice(0, 8)}>{(x) => <span class="prow"><span>{x.why}</span><span>session {x.session}</span></span>}</For>
              </Show>
            </section>
            <section class="pcard span-6" aria-label="Inline segmentation">
              <p class="l0-label">Inline segmentation (VLAN / OVS)</p>
              <p class="l0-card-sub">Zones are enforced in the device itself. Switch-level segmentation needs Open vSwitch.</p>
              <Gate cap="openvswitch" notBuilt="Mission Control has no screen for this yet."><button class="hp-btn">Configure segmentation</button></Gate>
            </section>
            <section class="pcard span-12" aria-label="Segment posture">
              <p class="l0-label">Segment posture (fail-open / fail-closed)</p>
              <p class="l0-card-sub">What each segment does if inspection stops: keep traffic flowing (fail-open, the default) or hold it (fail-closed).</p>
              <span class="gate gate--off">
                <span class="gate-body" ref={(el) => el.setAttribute('inert', '')} aria-hidden="true"><button class="hp-btn">Change posture</button></span>
                <span class="gate-reason" role="note">This device does not report its fail mode yet, so it cannot be shown or changed here: a setting that cannot be read back is not offered.</span>
              </span>
            </section>
          </div>
        </Show>
      </main>

      <Drawer open={!!change() || adding() || revokingAll()} title={revokingAll() ? 'Remove all owner rules' : adding() ? 'New rule' : change()?.op === 'remove' ? 'Remove rule' : 'Change'} onClose={closeDrawer}>
        <Show when={revokingAll()}>
          <RevokeAllPlan onDone={closeDrawer} />
        </Show>
        <Show when={adding() && !change()}>
          <div class="l0-chips" role="group" aria-label="Rule type">
            <For each={['shield_block', 'shield_allow'] as OwnerKind[]}>{(k) => (
              <button class={`l0-chip${newKind() === k ? ' is-on' : ''}`} aria-pressed={newKind() === k} onClick={() => setNewKind(k)}>{KIND_LABEL[k]}</button>
            )}</For>
          </div>
          <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>
            Domain
            <input value={newDomain()} onInput={(e) => setNewDomain(e.currentTarget.value)} placeholder="example.com"
              style={{ font: 'inherit', 'font-size': '16px', 'min-height': '44px', padding: '0 12px', background: 'var(--hp-surface)', color: 'var(--hp-text-primary)', border: '1px solid var(--hp-border)', 'border-radius': 'var(--hp-radius)' }} />
          </label>
          <Show when={sample()} fallback={
            <button class="hp-btn hp-btn--primary" disabled={!validDomain()}
              onClick={() => setChange({ op: 'set', kind: newKind(), target: newDomain().trim().toLowerCase(), value: newKind() === 'shield_block' ? 'block' : 'allow' })}>Preview the change</button>
          }>
            <PlanDiff lines={[{ kind: 'added', text: `${KIND_LABEL[newKind()]} · ${newDomain() || 'example.com'}` }]}
              onApprove={() => Promise.reject(new Error('Preview: no device is connected to apply this.'))} />
          </Show>
        </Show>
        <Show keyed when={change()}>{(c) => (
          <OwnerChangePlan change={c} title={c.op === 'remove' ? 'Remove this owner rule' : 'Proposed rule'} onDone={closeDrawer} />
        )}</Show>
        <Show when={!revokingAll()}>
          <p class="pcard-note">Rules for malicious domains are refused by the device: a confirmed threat-intel or malware entry always wins over an allow.</p>
        </Show>
      </Drawer>
    </AppShell>
  );
};

export default ProtectApp;
