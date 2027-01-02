/**
 * SigningKeyPanel — the owner's signing key in this browser (ADR 0058 D3/D4; wireframe "Setup step: create
 * your signing key").
 *
 *   create   needs a backup passphrase; the key is stored NON-extractable and the passphrase-wrapped
 *            backup (encrypted PKCS#8) downloads once, right then — the only copy that leaves the browser
 *   import   an encrypted backup (+ passphrase) or a plain PKCS#8 PEM from `policy-sign.py keygen`
 *   trust    GET /api/anchor when served (vendor key, enrolled owner key), else /api/network's trust anchor
 *   enroll   one-shot: makes this key the device's owner key (proof "HQENR1"||key, owner-key re-auth);
 *            afterwards WAN / WIFI / POLICY uploads must be signed by it
 *   rotate   a new key, authorised by the current one for this device (store/keyChange.ts), new backup, then swapped in
 * The private key and the passphrase never reach the device.
 */
import { type Component, For, Show, createSignal, onMount } from 'solid-js';
import { backupOk, verifyBackup, limitedBrowser, ownerKey, loadOwnerKey, checkSigning, signingSupported, generateOwnerKey, importOwnerKeyPem, exportOwnerKeyBackup, deleteOwnerKey, download, enrollProof, prepareRotation, MIN_PASSPHRASE } from '../store/signing';
import { isEncryptedPem } from '../store/keyBackup';
import { orderDevice } from '../store/keyChange';
import { anchorView, anchorState, lockedWhy, refreshAnchor, enroll, rotate, trusts } from '../store/anchor';
import { NoAnswer } from '../store/actions';
import { networkView } from '../store/networkLive';
import { approve, askOwnerKey } from '../store/approve';
import Icon from './Icon';
import Answer from './Answer';
import { refusedText } from '../store/refused';

const input = { font: 'inherit', 'font-size': '16px', 'min-height': '44px', padding: '0 12px', background: 'var(--hp-surface)', color: 'var(--hp-text-primary)', border: '1px solid var(--hp-border)', 'border-radius': 'var(--hp-radius)', width: '100%', 'box-sizing': 'border-box' } as const;
const LOSS = 'If you lose both this browser’s key and the backup, getting control back needs physical access to the device: re-flashing its boot card. A factory reset does not change which signing key the device trusts.';

const SigningKeyPanel: Component<{ compact?: boolean; /** compact, but this key is the wrong one: offer the import. */ replace?: boolean; /** compact, but the device trusts no owner key yet: offer that too. */ enroll?: boolean }> = (props) => {
  const [msg, setMsg] = createSignal('');
  const [pem, setPem] = createSignal('');
  const [pass, setPass] = createSignal('');
  const [pass2, setPass2] = createSignal('');
  const [importing, setImporting] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  onMount(() => { void checkSigning(); void loadOwnerKey(); void refreshAnchor(); });

  const fp = () => ownerKey()?.pubHex.slice(0, 8) ?? '';
  const passOk = () => pass().length >= MIN_PASSPHRASE && pass() === pass2();
  const run = async (f: () => Promise<unknown>, ok: string) => {
    setMsg(''); setBusy(true);
    try { await f(); setMsg(ok); } catch (e) { setMsg(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  };

  /** What the device trusts for signed configuration, compared in full where the device reports it. */
  const trust = () => {
    const me = ownerKey()?.pubHex;
    if (!me) return null;
    const a = anchorView();
    if (lockedWhy() !== null) return { ok: false, text: 'This device is locked and takes no key now. Restart it first.' };
    if (a) {
      if (a.owner_key) return a.owner_key === me
        ? { ok: true, text: 'The device trusts this signing key: it signs your internet, Wi-Fi and firewall settings.' }
        : { ok: false, text: `The device trusts a different signing key (${a.owner_key.slice(0, 8)}…). Import that key's backup to sign for it.` };
      if (a.vendor_key) return a.vendor_key === me
        ? { ok: true, text: 'This is the image’s operator key: the device accepts files signed with it.' }
        : { ok: false, text: `The device verifies files with the image's operator key (${a.vendor_key.slice(0, 8)}…), not this one. Make the device trust this key below.` };
      return { ok: false, text: 'This device has no operator key (standalone): it accepts unsigned boot files. Make the device trust this key below.' };
    }
    const t = networkView()?.trust_anchor;
    if (!t) return null;
    if (t.state.startsWith('standalone')) return { ok: false, text: 'This device has no operator key (standalone): it accepts unsigned files and does not check this key.' };
    const same = t.public_key ? t.public_key.toLowerCase() === me : t.key.toLowerCase() === fp();
    return same ? { ok: true, text: `The device trusts this key (${t.public_key ? 'full public key matches' : `pinned operator key ${t.key}…`}).` }
      : { ok: false, text: `The device trusts a different key (${t.key}…). Files signed here will be refused.` };
  };

  const create = () => run(async () => {
    const { backup } = await generateOwnerKey(pass());
    download('owner-signing-key.pem', backup, 'application/x-pem-file');
    setPass(''); setPass2('');
  }, 'Key created. Its backup (encrypted with your passphrase) downloaded: keep it offline. ' + LOSS);

  const doEnroll = () => run(async () => {
    const k = await askOwnerKey('Make the device trust this signing key?', 'This is one-shot. Afterwards the device refuses internet, Wi-Fi and firewall changes that are unsigned or signed only with the image\u2019s key. The factory files on its boot card keep working. Changing it later needs this key (rotate) or re-flashing the device; a factory reset keeps it.', 'Trust this key');
    if (!k) throw new Error('Cancelled.');
    const p = await enrollProof();
    const r = await enroll({ public_key: p.publicKey, proof: p.proof, owner_key: k });
    if (!r.ok) throw new Error(refusedText(r.refused));
  }, 'Done: the device now trusts this signing key.');

  const doRotate = () => run(async () => {
    const a = anchorView()!;
    const gen = a.owner_generation + 1;
    if (!(await approve({ title: 'Replace the signing key?', body: 'A new key takes the place of this one, here and on the device. Afterwards the device accepts only the new key, and backups of this one are of no use. The backup of the new key downloads first: keep it.', confirm: 'Replace the key', destructive: true }))) throw new Error('Cancelled. Your current key is unchanged.');
    // Signed with the current key (R6 = D) before the new one replaces it here; no owner token.
    const r0 = await prepareRotation(gen, pass(), orderDevice(a));
    // The backup first: once the device says yes, the new key is the only one it accepts.
    const file = `owner-signing-key-${gen}.pem`;
    download(file, r0.backup, 'application/x-pem-file');
    try {
      const r = await rotate({ public_key: r0.publicKey, proof: r0.proof, generation: String(gen), signature: r0.signature }, a.owner_key!);
      if (!r.ok) throw new Error(`The device refused (${r.refused}), so your current key is unchanged. The backup ${file} is not in use; delete it.`);
    } catch (e) {
      if (!(e instanceof NoAnswer)) throw e;
      const yes = await trusts(r0.publicKey);
      if (yes === false) throw new Error(`The device still trusts your current key. The backup ${file} is not in use; delete it and try again.`);
      if (yes === null) throw new Error(`The device did not answer, so it is not known which key it trusts now. Keep the new backup ${file} and the old one. When the device answers again, this page says which key it trusts; import that backup if it is not the key in this browser.`);
    }
    try { await r0.commit(); } catch { throw new Error(`The device trusts the new key, but this browser could not store it. Import the backup ${file}.`); }
    void refreshAnchor();
    setPass(''); setPass2('');
  }, 'Rotated: the device now trusts the new key, which replaced the old one here. Its encrypted backup downloaded. ' + LOSS);

  const PassFields = () => (
    <>
      <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Backup passphrase (at least {MIN_PASSPHRASE} characters)
        <input style={input} type="password" value={pass()} onInput={(e) => setPass(e.currentTarget.value)} autocomplete="new-password" /></label>
      <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Repeat it
        <input style={input} type="password" value={pass2()} onInput={(e) => setPass2(e.currentTarget.value)} autocomplete="new-password" /></label>
      <Show when={pass2() && pass() !== pass2()}><p class="plan-diff-warn" style={{ margin: 0 }}>The passphrases differ.</p></Show>
    </>
  );

  return (
    <div class="pcard" aria-label="Signing key">
      <p class="l0-label">Your signing key</p>
      <Show when={signingSupported() !== false} fallback={
        <p class="gate-reason">This browser cannot create Ed25519 signatures. Use a current Chrome, Edge, Firefox or Safari.</p>
      }>
        <Show when={ownerKey()} fallback={
          <>
            <Show when={!props.compact}>
              <p class="l0-card-sub">Big changes — your internet login, Wi-Fi or firewall — only apply when you sign them with this key. It stays in this browser and cannot be read back out; the device keeps only the public half.</p>
            </Show>
            <PassFields />
            <p class="pcard-note">The passphrase encrypts the one backup file you download now. It is never sent anywhere. {LOSS}</p>
            <div class="l0-card-foot">
              <button class="hp-btn hp-btn--primary" disabled={!passOk() || busy()} onClick={() => void create()}>Create key and download backup</button>
              <button class="hp-btn" onClick={() => setImporting(!importing())}>Import a backup</button>
            </div>
          </>
        }>
          <span class="prow"><span>Public key</span><span style={{ 'white-space': 'normal', 'overflow-wrap': 'anywhere', 'text-align': 'right' }}>{ownerKey()!.pubHex}</span></span>
          <span class="prow"><span>Fingerprint</span><span>{fp()}…</span></span>
          <span class="prow"><span>Origin</span><span>{ownerKey()!.source === 'generated' ? 'created in this browser' : 'imported'} · {new Date(ownerKey()!.created).toLocaleDateString()}</span></span>
          <Show when={!backupOk()}>
            <div class="pcard" aria-label="Check your backup" style={{ 'border-color': 'var(--hp-color-status-attention-border)', padding: '12px' }}>
              <p class="l0-label">Check your backup</p>
              <p class="l0-card-sub" style={{ margin: 0 }}>This key cannot be copied out of the browser, so the downloaded file is its only other copy. Pick it and enter its passphrase to prove it opens before the device is told to trust this key.</p>
              <Show when={limitedBrowser()}><p class="plan-diff-warn" style={{ margin: 0 }}>This looks like a sign-in or in-app browser, which often blocks downloads and forgets keys. Open this page in your normal browser first.</p></Show>
              <input type="file" accept=".pem,application/x-pem-file,text/plain" aria-label="Backup file" onChange={async (e) => { const f = e.currentTarget.files?.[0]; setPem(f ? await f.text() : ''); }} />
              <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Backup passphrase
                <input style={input} type="password" value={pass()} onInput={(e) => setPass(e.currentTarget.value)} autocomplete="current-password" /></label>
              <div class="l0-card-foot"><button class="hp-btn hp-btn--primary" disabled={!pem().includes('PRIVATE KEY') || busy()} onClick={() => void run(async () => { await verifyBackup(pem(), pass()); setPem(''); setPass(''); }, 'Backup checked: it opens and holds this key.')}>Check backup</button></div>
            </div>
          </Show>
          <Show when={trust()}>
            <p class={trust()!.ok ? 'go-state--up' : 'plan-diff-warn'} role="status" style={{ margin: 0 }}><Icon name={trust()!.ok ? 'check' : 'warning'} inline /> {trust()!.text}</p>
          </Show>

          <Show when={(!props.compact || props.enroll) && anchorView()}>
            <div aria-label="Signing key on the device" style={{ display: 'grid', gap: '8px' }}>
              <span class="prow"><span>Device verifies settings with</span><span>{anchorView()!.config_files_verified_by}</span></span>
              <Show when={anchorView()!.floors}>
                <For each={(['wan', 'wifi', 'policy'] as const).filter((k) => anchorView()!.floors![k] !== undefined)}>{(k) => {
                  const f = () => { const v = anchorView()!.floors![k]!; return typeof v === 'number' ? { current: null, floor: v } : v; };
                  return (
                    <span class="prow"><span>{k === 'wan' ? 'Internet' : k === 'wifi' ? 'Wi-Fi' : 'Firewall'} settings</span>
                      <span>{f().current !== null ? `generation ${f().current} · ` : ''}older than {f().floor + 1} refused</span></span>
                  );
                }}</For>
              </Show>
              <Show when={anchorView()!.can === 'enroll' && anchorView()!.vendor_key !== ownerKey()!.pubHex}>
                <p class="l0-card-sub">Make the device trust this signing key: from then on only files signed with it change the internet, Wi-Fi or firewall settings. One-shot; the factory files on the boot card keep working.</p>
                <div class="l0-card-foot"><button class="hp-btn hp-btn--primary" disabled={busy() || !backupOk()} onClick={() => void doEnroll()} title={backupOk() ? undefined : 'Check your backup first'}>Make the device trust this key</button></div>
              </Show>
              <Show when={anchorView()!.can === 'rotate' && anchorView()!.owner_key === ownerKey()!.pubHex}>
                <p class="l0-card-sub">Rotate: make a new signing key, authorised by this one (generation {anchorView()!.owner_generation} → {anchorView()!.owner_generation + 1}). The new key gets its own encrypted backup.</p>
                <PassFields />
                <div class="l0-card-foot"><button class="hp-btn" disabled={!passOk() || busy()} onClick={() => void doRotate()}>Rotate the signing key</button></div>
              </Show>
            </div>
          </Show>
          <Show when={!props.compact && anchorState() === 'absent'}>
            <p class="pcard-note">This device cannot be told to trust a signing key yet; it verifies files with the image's operator key.</p>
          </Show>

          <div class="l0-card-foot">
            <Show when={ownerKey()!.exportable}>
              <button class="hp-btn" disabled={busy()} onClick={async () => {
                const a = await approve({ title: 'Download an encrypted backup?', body: 'The passphrase encrypts the file; it is never sent anywhere.', confirm: 'Download', passphrase: { label: 'Backup passphrase', min: MIN_PASSPHRASE } });
                if (a) void run(async () => download('owner-signing-key.pem', await exportOwnerKeyBackup(a.passphrase), 'application/x-pem-file'), 'Encrypted backup downloaded.');
              }}>Download encrypted backup</button>
            </Show>
            <Show when={props.compact && props.replace}><button class="hp-btn" onClick={() => setImporting(!importing())}>Import a backup</button></Show>
            <Show when={!props.compact}>
              <button class="hp-btn" onClick={() => setImporting(!importing())}>Replace with another key</button>
              <button class="hp-btn" onClick={async () => { if (await approve({ title: 'Remove the signing key from this browser?', body: 'Without its backup it is gone for good.', confirm: 'Remove', destructive: true })) void run(deleteOwnerKey, 'Removed from this browser.'); }}>Remove from this browser</button>
            </Show>
          </div>
        </Show>
        <Show when={importing()}>
          <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Paste the backup (PEM)
            <textarea rows={5} value={pem()} onInput={(e) => setPem(e.currentTarget.value)} spellcheck={false}
              style={{ font: '12px var(--hp-font-mono)', padding: '8px', background: 'var(--hp-surface)', color: 'var(--hp-text-primary)', border: '1px solid var(--hp-border)', 'border-radius': 'var(--hp-radius)' }} />
          </label>
          <Show when={isEncryptedPem(pem())}>
            <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Backup passphrase
              <input style={input} type="password" value={pass()} onInput={(e) => setPass(e.currentTarget.value)} autocomplete="current-password" /></label>
          </Show>
          <div class="l0-card-foot"><button class="hp-btn hp-btn--primary" disabled={!pem().includes('PRIVATE KEY') || busy()}
            onClick={() => void run(async () => { await importOwnerKeyPem(pem(), pass()); setPem(''); setPass(''); setImporting(false); }, 'Key imported. It stays in this browser and cannot be read back out.')}>Import</button></div>
        </Show>
        <p class="pcard-note">Passkeys and hardware security keys sign in a format the device does not check yet (ADR 0058), so the key lives in this browser.</p>
      </Show>
      <Answer text={msg()} style={{ margin: 0 }} />
    </div>
  );
};

export default SigningKeyPanel;
