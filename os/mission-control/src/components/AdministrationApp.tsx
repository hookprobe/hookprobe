/**
 * AdministrationApp — Administration (`/admin/identity`): identity, the device and its lifecycle
 * (wireframe "Administration"; requirements doc §12). A settings layout: section list + pane.
 *
 *   Edge node      the Platform Manifest's grants and denials (with reasons), health, retention
 *   Signed packs   ADR 0056 upload: container (X.SIG + X.TXT) → begin (owner key) → chunks →
 *                  device verification (digest, signature, anti-rollback) → activate (owner key)
 *   Identity       owner-key rotation (ends every session) and sign out
 *   AI models      the planner's real status; no model is claimed when none is configured
 *   Audit log      accepted and refused actions, refused owner writes, upload events
 *   Feedback       the product-health beacon page (off by default)
 *   Factory reset  typed ERASE + reason + owner key; the device erases owner data and restarts
 * With no device answering, sample values render under the Sample-data banner.
 */
import { type Component, For, Show, createSignal, onMount } from 'solid-js';
import { substrate, deviceStats } from '../store/mock';
import { healthChecked, degraded } from '../store/health';
import { capList } from '../store/capabilities';
import { actionsView, refreshActions, NoAnswer, post, whyFailed } from '../store/actions';
import { devices, readDevices } from '../store/obsLive';
import { targetText } from '../store/deviceNames';
import { ownerRules, refreshOwnerRules } from '../store/ownerRules';
import { uploadView, refreshUploads, uploadPack, rollbackPack, PACK_LABEL, CONNECTIVITY, type UploadStep } from '../store/packUpload';
import { fetchPlannerStatus, type PlannerStatus } from '../store/plannerApi';
import AppShell from './AppShell';
import { systemView, refreshSystem, bytesOf } from '../store/system';
import AdminTabs from './AdminTabs';
import { postSigned, MSG } from '../store/envelope';
import { approve, askOwnerKey } from '../store/approve';
import SigningKeyPanel from './SigningKeyPanel';
import RestartButton from './RestartButton';
import SignIns from './SignIns';
import AccessRecord from './AccessRecord';
import WebsitePanel from './WebsitePanel';
import { refreshWebsite, websiteView } from '../store/website';
import MessagesPanel from './MessagesPanel';
import { messagesView, refreshMessages } from '../store/messages';
import AccountsPanel from './AccountsPanel';
import { accountsDatabase, refreshAccountsDatabase } from '../store/accountsDatabase';
import { startNetworkLive } from '../store/networkLive';
import Icon from './Icon';
import PlanStep from './PlanStep';
import Answer from './Answer';
import { refusedText } from '../store/refused';

type Sec = 'edge' | 'packs' | 'website' | 'messages' | 'accounts' | 'signing' | 'identity' | 'ai' | 'audit' | 'feedback' | 'reset';
/** The device's refusals for a password change, in words (kernel ownerapi::rotate_owner_key). */
const PW_REFUSED: Record<string, string> = {
  're-authentication failed': 'the device did not accept the current password. After five wrong tries, wait a minute: until then it does not accept the right one either.',
  'new_owner_key: 16-128 characters, different from the current key': 'the new password must be 16 to 128 characters and different from the current one.',
  'reason required': 'give a reason of at least 3 characters.',
  'rate limited: at most 20 writes a minute per session': 'too many changes in a minute; wait a moment and try again.',
  replay: 'the request was sent twice; try again.',
  'no journal: the rotation would not survive a reboot': 'this device has no storage to keep a new password across a restart, so it keeps the one on its label.',
  'journal full': 'the device\u2019s settings journal is full.',
  origin: 'the request did not come from this page; reload and try again.',
  csrf: 'your session expired; reload and try again.',
};

const SECTIONS: [Sec, string][] = [['edge', 'Edge node'], ['packs', 'Signed packs'], ['website', 'Website'], ['messages', 'Messages'], ['accounts', 'Accounts'], ['signing', 'Signing key'], ['identity', 'Identity and access'], ['ai', 'AI models'], ['audit', 'Audit log'], ['feedback', 'Feedback and diagnostics'], ['reset', 'Factory reset']];
const STEPS: [UploadStep, string][] = [['begin', 'Begin'], ['upload', 'Upload'], ['verify', 'Device verifies'], ['activate', 'Activate'], ['done', 'Active']];
const field = { font: 'inherit', 'font-size': '16px', 'min-height': '44px', padding: '0 12px', background: 'var(--hp-surface)', color: 'var(--hp-text-primary)', border: '1px solid var(--hp-border)', 'border-radius': 'var(--hp-radius)' } as const;

const AdministrationApp: Component = () => {
  const [sec, setSec] = createSignal<Sec>('edge');
  // Deep link: `/admin/identity#ai` opens a section directly (the Copilot's "no model" panel links here).
  onMount(() => {
    const want = location.hash.slice(1);
    const hit = SECTIONS.find(([s]) => s === want);
    if (hit) setSec(hit[0]);
  });
  const [planner, setPlanner] = createSignal<PlannerStatus | null | 'unreachable'>(null);
  const [packType, setPackType] = createSignal('ioc');
  const [file, setFile] = createSignal<File | null>(null);
  const [step, setStep] = createSignal<UploadStep | null>(null);
  const [sent, setSent] = createSignal(0);
  const [msg, setMsg] = createSignal('');
  /** What became of the upload: beside its button, because the top of the page is out of sight there on a phone. */
  const [upMsg, setUpMsg] = createSignal<{ ok: boolean; text: string } | null>(null);
  const [newKey, setNewKey] = createSignal('');
  const [newKey2, setNewKey2] = createSignal('');
  const [erase, setErase] = createSignal('');

  onMount(() => {
    void refreshActions(); void readDevices(); void refreshOwnerRules(); void refreshUploads(); void refreshWebsite(); void refreshMessages(); void refreshAccountsDatabase(); void refreshSystem(); startNetworkLive();
    void fetchPlannerStatus().then(setPlanner).catch(() => setPlanner('unreachable'));
  });

  const sample = () => healthChecked() && !substrate();
  const caps = () => capList();
  const ds = () => deviceStats();

  const upload = async () => {
    const f = file(); if (!f) return;
    setUpMsg(null); setSent(0);
    try {
      const r = await uploadPack(packType(), f, () => (packType() === 'os_image'
        ? askOwnerKey('Update this device now?', 'The device checks the signature and that the image is newer, writes it, and restarts by itself. If it is your router, internet and Wi-Fi are gone until it is back.', 'Update and restart')
        : askOwnerKey('Send this pack to the device?', 'It changes what the device enforces. The device checks the signature and that it is newer first.', 'Send')), (s, n) => { setStep(s); setSent(n); });
      setRolledStaged(r.staged); setUpMsg({ ok: true, text: r.text });
    } catch (e) {
      setStep(null);
      setUpMsg({ ok: false, text: whyFailed(e) });
      void refreshUploads(); // the refusal is in the device's own audit trail; show it
    }
  };

  const [rolledStaged, setRolledStaged] = createSignal(false);
  const rollback = async (type: string, gen: number) => {
    const conn = CONNECTIVITY.has(type);
    const target = uploadView()?.types.find((t) => t.type === type)?.rollback_to ?? undefined;
    if (!(await approve({ title: `Roll back ${PACK_LABEL[type] ?? type}?`, body: `From generation ${gen} to generation ${target}, the previous verified one kept on the device.${conn ? '\n\nThis re-applies the older connectivity settings: if they no longer match your internet line or Wi-Fi, the device may go offline until you fix them.' : ''}`, confirm: 'Roll back', destructive: true }))) return;
    setMsg('');
    try {
      // Signed with your signing key (R6 = D); the target generation must be one the device reports.
      const r = await rollbackPack(type, target);
      setRolledStaged(r.staged); setMsg(r.text);
    } catch (e) { setMsg(whyFailed(e)); }
  };

  const rotate = async () => {
    const a = await approve({ title: 'Change the device password?', body: 'Every session ends, including this one. Sign in again with the new password. If you lose it, only re-flashing OWNER.TXT gets you back in.', confirm: 'Change it', destructive: true, reason: {}, key: { label: 'Current device password' } });
    if (!a) return;
    const cur = a.key, reason = a.reason;
    let r: { ok: boolean; refused?: string };
    try { r = await post<{ ok: boolean; refused?: string }>('/api/owner-key', { owner_key: cur, new_owner_key: newKey().trim(), reason: reason.trim(), permanent: 'true' }); }
    catch (e) {
      setMsg(e instanceof NoAnswer
        ? 'The device did not answer, so it is not known whether the password changed. Sign in again: try the new password first, then the old one.'
        : `Your password is unchanged. ${whyFailed(e)}`);
      return;
    }
    if (r.ok) {
      setNewKey(''); setNewKey2('');
      setMsg('Device password changed. Every session has ended: sign in again with the new password.');
      setTimeout(() => { location.href = '/login'; }, 2500);
    } else setMsg(`Not changed: ${PW_REFUSED[r.refused ?? ''] ?? `the device refused (${r.refused}).`}`);
  };

  const reset = async () => {
    const a = await approve({ title: 'Factory reset this device?', body: 'Erases owner settings and restarts the device as shipped. Your enrolled signing key and signed boot files stay.', confirm: 'Erase and restart', destructive: true, reason: {} });
    if (!a) return;
    const reason = a.reason;
    // R6 = D: authorised by an HQMGMT1 envelope (msg 32) signed with your signing key, not the owner token.
    try {
      const r = await postSigned<{ ok: boolean; refused?: string; note?: string }>('/api/factory-reset', { confirm: 'ERASE', reason: reason.trim(), permanent: 'true' }, { msg: MSG.FACTORY_RESET });
      setMsg(r.ok ? (r.note ?? 'Factory reset sealed. The device restarts.') : refusedText(r.refused, 'Refused by the device'));
    } catch (e) { setMsg(whyFailed(e)); }
  };

  return (
    <AppShell path="/admin/identity">
      <main class="pro-main" aria-label="Administration">
        <div class="pro-head">
          <div>
            <h1 class="pro-title">Administration</h1>
            <p class="pro-sub">Identity, the device and its lifecycle{substrate() ? ' · live from this device' : ''}</p>
          </div>
        </div>
        <AdminTabs current="/admin/identity" />
        <Answer text={sec() !== 'identity' && msg()} />

        <div class="obs-grid">
          <nav class="pcard obs-sources" aria-label="Settings">
            <For each={SECTIONS.filter(([s]) => (s !== 'website' || websiteView()) && (s !== 'messages' || messagesView()) && (s !== 'accounts' || accountsDatabase()))}>{([s, label]) => (
              <button class={`shell-rail-item${sec() === s ? ' is-active' : ''}`} aria-pressed={sec() === s} onClick={() => { setSec(s); setMsg(''); }}>{label}</button>
            )}</For>
          </nav>

          <section style={{ display: 'flex', 'flex-direction': 'column', gap: '16px', 'min-width': 0 }}>
            <Show when={sec() === 'edge'}>
              <div class="bento">
                <div class="pcard span-12">
                  <p class="l0-label">Platform manifest · {caps().source === 'device' ? 'reported by this device' : 'sample (the device has not reported its own)'}</p>
                  <div class="l0-chips">
                    <For each={caps().granted}>{(c) => <span class="inc-status" style={{ color: 'var(--hp-text-primary)' }}><Icon name="check" inline /> {c}</span>}</For>
                  </div>
                  <Show when={caps().denied.length > 0}>
                    <p class="l0-label" style={{ 'margin-top': '8px' }}>Not granted on this hardware</p>
                    <For each={caps().denied}>{([c, why]) => <span class="prow"><span><s>{c}</s></span><span style={{ 'font-family': 'var(--hp-font)', 'white-space': 'normal', 'text-align': 'right' }}>{why}</span></span>}</For>
                    <p class="pcard-note">Controls that need these show greyed with the reason everywhere in Mission Control.</p>
                  </Show>
                </div>
                <div class="pcard span-6">
                  <p class="l0-label">Device</p>
                  <span class="prow"><span>Operating system</span><span>{sample() ? 'HookProbe OS · heqk' : substrate() ? `HookProbe OS · ${substrate()}` : '—'}</span></span>
                  <span class="prow"><span>Status</span><span>{degraded() ? 'degraded · enforcing last approved state' : sample() ? 'online' : substrate() ? 'online' : '—'}</span></span>
                  <span class="prow"><span>Rules armed</span><span>{sample() ? '11' : ds()?.rulesActive ?? '—'}</span></span>
                  <span class="prow"><span>Clock</span><span>{sample() ? 'ntp' : ds()?.clock ?? '—'}</span></span>
                  <span class="prow"><span>Last restart</span><span>{sample() ? 'power-on' : ds()?.lastReset ?? '—'}</span></span>
                </div>
                <div class="pcard span-6">
                  <p class="l0-label">Storage and retention</p>
                  <span class="prow"><span>Detections kept</span><span>{sample() ? '214 of 256' : ds() ? `${ds()!.detections} of ${ds()!.detectionsCap}` : '—'}</span></span>
                  <span class="prow"><span>Kept across restart</span><span>{sample() ? 'newest 64' : ds() ? (ds()!.sealedCap > 0 ? `newest ${ds()!.sealedCap}` : 'none (memory only)') : '—'}</span></span>
                  <span class="prow"><span>Owner journal</span><span>{sample() ? 'persistent · 12 records' : ownerRules() ? (ownerRules()!.persistent ? `persistent · ${ownerRules()!.journal.records} records` : 'memory only (no data volume)') : '—'}</span></span>
                  <p class="pcard-note">To keep more, send events out from Timeline &amp; Export or an alert webhook.</p>
                </div>
              </div>
            </Show>

            <Show when={sec() === 'packs'}>
              <div class="pcard">
                <p class="l0-label">Packs on this device</p>
                <div class="l0-table-wrap"><table class="l0-table obs-table">
                  <thead><tr><th scope="col">Pack</th><th scope="col">Generation</th><th scope="col">Source</th><th scope="col">Takes effect</th><th scope="col">Max size</th><th scope="col"><span class="sr-only">Rollback</span></th></tr></thead>
                  <tbody>
                    <Show when={!sample()} fallback={<tr><td>{PACK_LABEL.ioc}</td><td>7</td><td>store</td><td>now</td><td>16 MB</td><td /></tr>}>
                      <For each={uploadView()?.types ?? []} fallback={<tr><td colSpan={6} class="l0-muted">Not reported.</td></tr>}>{(t) => (
                        <tr><td>{PACK_LABEL[t.type] ?? t.type}</td><td class="l0-num" style={{ 'font-weight': 400 }}>{t.generation || '—'}</td><td>{t.source === 'store' ? 'uploaded' : 'from the boot image'}</td>
                          <td>{t.applies === 'next_boot' ? 'at the next restart' : t.applies === 'now' ? 'now' : '—'}</td><td>{Math.round(t.cap / 1024)} KB</td>
                          <td><Show when={typeof t.rollback_to === 'number'}>
                            <button class="hp-btn" style={{ 'min-height': '44px' }} onClick={() => void rollback(t.type, t.generation)}>Roll back to {t.rollback_to}</button>
                          </Show></td></tr>
                      )}</For>
                    </Show>
                  </tbody>
                </table></div>
                <Show when={rolledStaged()}><div class="l0-card-foot"><RestartButton label="Restart to apply the rollback" /></div></Show>
                <Show when={uploadView() && !uploadView()!.store}><p class="gate-reason">This device has no artifact store (no data volume), so uploads are refused; packs come from the boot image.</p></Show>
              </div>
              <div class="pcard">
                <p class="l0-label">Upload a signed pack</p>
                <p class="l0-card-sub">Choose the pack type and the container you built offline (<code>cat X.SIG X.TXT</code>). The device checks the digest, your operator signature and that it is newer than the active one before anything changes.</p>
                <div class="l0-chips" role="group" aria-label="Pack type">
                  <For each={Object.keys(PACK_LABEL)}>{(t) => (
                    <button class={`l0-chip${packType() === t ? ' is-on' : ''}`} aria-pressed={packType() === t} onClick={() => setPackType(t)}>{PACK_LABEL[t]}</button>
                  )}</For>
                </div>
                <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Container file
                  <input type="file" style={Object.assign({}, field, { padding: '8px' })} onChange={(e) => { setFile(e.currentTarget.files?.[0] ?? null); setUpMsg(null); }} /></label>
                <Show when={step()}>
                  <ol class="plan-steps" aria-label="Upload progress">
                    <For each={STEPS}>{([s, label]) => {
                      const i = STEPS.findIndex(([x]) => x === s), cur = STEPS.findIndex(([x]) => x === step());
                      return <PlanStep cls={`plan-step${i < cur || step() === 'done' ? ' plan-step--done' : i === cur ? ' plan-step--now' : ''}`}>{label}{s === 'upload' && step() === 'upload' && file() ? ` ${Math.round((sent() / file()!.size) * 100)}%` : ''}</PlanStep>;
                    }}</For>
                  </ol>
                </Show>
                <div class="l0-card-foot">
                  <button class="hp-btn hp-btn--primary" disabled={sample() || !file() || (step() !== null && step() !== 'done')} onClick={() => void upload()}>Upload and verify</button>
                </div>
                <Answer text={upMsg()?.text} class={upMsg()?.ok ? 'l0-card-sub' : 'plan-diff-warn'} style={{ margin: 0 }} />
                <Show when={sample()}><p class="gate-reason">Preview: on a device this uploads, verifies and activates the pack (device password once; activation is signed with your signing key).</p></Show>
              </div>
            </Show>

            <Show when={sec() === 'website'}><WebsitePanel /></Show>
            <Show when={sec() === 'messages' && messagesView()}><MessagesPanel /></Show>
            <Show when={sec() === 'accounts' && accountsDatabase()}><AccountsPanel /></Show>

            <Show when={sec() === 'signing'}>
              <SigningKeyPanel />
              <div class="pcard">
                <p class="l0-label">What it signs</p>
                <p class="l0-card-sub">Internet (WAN.TXT), Wi-Fi (WIFI.TXT) and firewall and routes (POLICY.TXT). Build a change in Get Online → Advanced, review it, sign it here in the browser; the device verifies your signature before anything changes.</p>
                <div class="l0-card-foot"><a class="hp-btn" href="/network/wan/advanced">Open Advanced settings</a></div>
              </div>
            </Show>

            <Show when={sec() === 'identity'}>
              <Show when={!sample()}><SignIns /><AccessRecord /></Show>
              <div class="pcard">
                <p class="l0-label">Device password</p>
                <p class="l0-card-sub">The device password (printed on its label) signs you in and confirms everyday changes. Changing it ends every session; the device keeps only a salted verifier, never the password. Settings that change how the device connects are signed with your signing key instead.</p>
                <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>New device password (16–128 characters)
                  <input type="password" style={field} value={newKey()} onInput={(e) => setNewKey(e.currentTarget.value)} autocomplete="new-password" /></label>
                <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Repeat the new device password
                  <input type="password" style={field} value={newKey2()} onInput={(e) => setNewKey2(e.currentTarget.value)} autocomplete="new-password" /></label>
                <Show when={newKey2() && newKey() !== newKey2()}><p class="plan-diff-warn" style={{ margin: 0 }}>The new passwords differ.</p></Show>
                <div class="l0-card-foot">
                  <button class="hp-btn hp-btn--primary" disabled={sample() || newKey().trim().length < 16 || newKey().length > 128 || newKey() !== newKey2()} onClick={() => void rotate()}>Change device password</button>
                  <Show when={substrate() === 'heqk'}>
                    <button class="hp-btn" onClick={async () => { try { await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' }); } catch { /* go anyway */ } location.href = '/login'; }}>Sign out</button>
                  </Show>
                </div>
                <Answer text={msg()} class={/^Not changed/.test(msg()) ? 'plan-diff-warn' : 'go-state--up'} style={{ margin: 0 }} />
                <p class="pcard-note">Lost the password? Re-flash OWNER.TXT on the boot disk: it always wins over a changed password.</p>
              </div>
            </Show>

            <Show when={sec() === 'ai'}>
              <div class="pcard">
                <p class="l0-label">AEGIS planner</p>
                <Show when={planner()} fallback={<p class="pcard-note">Checking…</p>}>
                  <Show when={planner() !== 'unreachable'} fallback={<p class="l0-card-sub">The planner service did not answer.</p>}>
                    <p class="l0-card-sub">{(planner() as PlannerStatus).configured ? `Connected: ${(planner() as PlannerStatus).model} at ${(planner() as PlannerStatus).endpoint}` : (planner() as PlannerStatus).message ?? 'No AI planner is configured.'}</p>
                  </Show>
                </Show>
                <p class="l0-card-sub">Without a model the deterministic reconciler still decides and enforces everything; the planner only explains and proposes plans you approve.</p>
                <span class="gate gate--off">
                  <span class="gate-body" ref={(el) => el.setAttribute('inert', '')} aria-hidden="true"><input style={field} placeholder="http://localhost:11434 (Ollama)" /></span>
                  <span class="gate-reason" role="note">This device has no on-device planner; connect one through a control plane (any OpenAI-compatible endpoint, or local Ollama / llama.cpp / vLLM).</span>
                </span>
              </div>
            </Show>

            <Show when={sec() === 'audit'}>
              <div class="pcard">
                <p class="l0-label">Actions (accepted and refused)</p>
                <Show when={(actionsView()?.audit.length ?? 0) > 0} fallback={<p class="pcard-note">{sample() ? 'isolate · Kitchen camera · accepted · "malware contact"' : 'No actions recorded since start-up.'}</p>}>
                  <For each={actionsView()!.audit.slice(0, 30)}>{(a) => <span class="prow"><span>{a.kind.replace('_', ' ')} · {targetText(devices(), a.target, true)} · "{a.reason}"</span><span>{a.ok ? 'accepted' : `refused: ${a.result}`} · {a.session}</span></span>}</For>
                </Show>
              </div>
              <div class="pcard">
                <p class="l0-label">Refused owner changes</p>
                <Show when={(ownerRules()?.refused.length ?? 0) > 0} fallback={<p class="pcard-note">None.</p>}>
                  <For each={ownerRules()!.refused}>{(x) => <span class="prow"><span>{x.why}</span><span>session {x.session}</span></span>}</For>
                </Show>
              </div>
              <div class="pcard">
                <p class="l0-label">Pack uploads</p>
                <Show when={(uploadView()?.recent.length ?? 0) > 0} fallback={<p class="pcard-note">None.</p>}>
                  <For each={uploadView()!.recent}>{(e) => <span class="prow"><span>{e.step} · {PACK_LABEL[e.type] ?? e.type}{e.why ? ` · ${e.why}` : ''}</span><span>{e.ok ? 'ok' : 'refused'}{e.generation ? ` · gen ${e.generation}` : ''}</span></span>}</For>
                </Show>
              </div>
            </Show>

            <Show when={sec() === 'feedback'}>
              <div class="pcard">
                <p class="l0-label">Feedback and diagnostics</p>
                <p class="l0-card-sub">The product-health beacon is off by default and never carries security data. Its page shows exactly what would leave the device and exports a diagnostics file that works air-gapped.</p>
                <div class="l0-card-foot"><a class="hp-btn" href="/admin/feedback">Open feedback and diagnostics</a></div>
              </div>
            </Show>

            <Show when={sec() === 'edge'}>
              {/* Board "Admin": the operating system — signed image generation, update, roll back (from /api/upload) */}
              <div class="pcard" aria-label="Operating system">
                <p class="l0-label">Operating system</p>
                {(() => {
                  const os = () => uploadView()?.types.find((t) => t.type === 'os_image');
                  const sys = () => systemView();
                  return (
                    <>
                      <span class="prow"><span>Version</span><span>{sample() ? 'sample' : sys()?.version ? `v${sys()!.version}${sys()!.codename ? ` "${sys()!.codename}"` : ''}${sys()!.build ? ` · build ${sys()!.build}` : ''}` : sys()?.build ? `build ${sys()!.build}` : 'not reported by this device yet'}</span></span>
                      <span class="prow"><span>Signed OS image</span><span>{sample() ? 'generation 14' : sys()?.svn != null ? `security version ${sys()!.svn}` : os() ? `generation ${os()!.generation}${os()!.source === 'boot' ? ' (from the boot card)' : ''}` : 'not reported'}</span></span>
                      <Show when={sample() || sys()}>
                        <span class="prow"><span>Boot slot</span><span>{sample() ? 'A' : sys()!.slot ? `${sys()!.slot}${sys()!.trial ? ' · on trial (confirms itself once healthy)' : ''}` : 'not reported'}</span></span>
                        <span class="prow"><span>Storage</span><span>{sample() ? '1.2 GB of 7.3 GB' : (() => { const st = sys()!.storage; return st && st.used != null && st.total != null ? `${bytesOf(st.used, st.total)}${st.retention_days != null ? ` · ${st.retention_days} days kept` : ''}` : 'not reported'; })()}</span></span>
                      </Show>
                      <p class="l0-card-sub" style={{ margin: 0 }}>Updates are signed OS images: the device checks the signature and that the image is newer, keeps the previous one, and restarts by itself to start the new one.</p>
                      <div class="l0-card-foot">
                        <button class="hp-btn" onClick={() => { setSec('packs'); setPackType('os_image'); setMsg(''); setUpMsg(null); }}>Update</button>
                        {/* The signed pack rollback (msg 24) covers data packs only; an OS image falls back through the boot
                            loader's A/B trial, which the device does not report here yet — so no button that cannot work. */}
                        <span class="gate gate--off"><span class="gate-body" ref={(el) => el.setAttribute('inert', '')} aria-hidden="true"><button class="hp-btn">Roll back</button></span>
                          <span class="gate-reason" role="note">{sample() ? 'Preview: no device is answering.' : 'A new OS image that fails to start falls back to the previous one by itself; a manual roll back is not offered here yet.'}</span></span>
                      </div>
                    </>
                  );
                })()}
              </div>
              <div class="pcard" aria-label="Restart">
                <p class="l0-label">Restart</p>
                <p class="l0-card-sub">Restarts the device (about a minute without network). Signed settings you have staged apply on the way up. Needs a reason and your device password.</p>
                <RestartButton sample={sample()} />
              </div>
            </Show>

            <Show when={sec() === 'reset'}>
              <div class="pcard" style={{ 'border-color': 'var(--hp-color-status-critical-border)' }}>
                <p class="l0-label" style={{ color: 'var(--hp-color-status-critical-fg)' }}>Factory reset</p>
                <p class="l0-card-sub">Erases owner settings (owner rules, a rotated sign-in key, alert hook, uploaded packs) and restarts the device as shipped. Sign in afterwards with the key on its label. Not touched: your signed boot files and an enrolled signing (owner) key — only re-flashing the device removes that.</p>
                <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Type ERASE to confirm
                  <input style={field} value={erase()} onInput={(e) => setErase(e.currentTarget.value)} autocomplete="off" /></label>
                <div class="l0-card-foot">
                  <button class="hp-btn" style={{ 'border-color': 'var(--hp-color-status-critical-border)', color: 'var(--hp-color-status-critical-fg)' }} disabled={sample() || erase() !== 'ERASE'} onClick={() => void reset()}>Erase this device</button>
                </div>
              </div>
            </Show>
          </section>
        </div>
      </main>
    </AppShell>
  );
};

export default AdministrationApp;
