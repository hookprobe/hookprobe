/**
 * SetupApp — first-run setup (`/setup`; ADR 0010; wireframes "Phone · First-run setup" and "Setup step:
 * create your signing key"; requirements doc §Zero-touch setup portal). Mobile-first, centred, no rail:
 * a conversation, not a form.
 *
 *   Hi → 1 Internet (what the device sees on its WAN port) → 2 Wi-Fi (name + password) → 3 Your key
 *   (the owner's signing key, in this browser) → Review (the plan as a diff) → Launch
 *
 * Launch is real: WAN.TXT and WIFI.TXT are built exactly as the device parses them, signed in the browser
 * (ADR 0058) and uploaded. A device that cannot take them over the network yet says so, and the signed
 * files are handed over for the boot card — the setup never pretends to have applied anything.
 * No `/api/provision/launch` is used: heqk does not serve it (gap G48).
 */
import { type Component, For, Show, createMemo, createSignal, onCleanup, onMount } from 'solid-js';
import { substrate, deviceStats } from '../store/mock';
import { healthChecked, loadHealth } from '../store/health';
import { networkState, networkView, startNetworkLive } from '../store/networkLive';
import { uploadPack, refreshUploads, uploadView } from '../store/packUpload';
import { backupOk, ownerKey, loadOwnerKey, signPack, signBundle, ownerKeyId, enrollProof, PACKS, download } from '../store/signing';
import { anchorView, anchorState, lockedWhy, refreshAnchor, enroll } from '../store/anchor';
import { configView, refreshConfig, restNote } from '../store/configState';
import { buildBundle, fromLegacy } from '../store/hqcfg';
import { nextGeneration } from '../store/bundle';
import ConfigBanners from './ConfigBanners';
import LockedNotice from './LockedNotice';
import { askOwnerKey } from '../store/approve';
import ApproveSheet from './ApproveSheet';
import { buildWan, buildWifi, checkWifi, checkWan, wanFormNow, type WanForm } from '../store/configBuild';
import SampleDataNotice from './SampleDataNotice';
import SigningKeyPanel from './SigningKeyPanel';
import RestartButton from './RestartButton';
import Icon from './Icon';
import { Logo } from './LogoMark';
import Answer from './Answer';
import { refusedText } from '../store/refused';

type Step = 'hi' | 'internet' | 'wifi' | 'key' | 'review' | 'launch' | 'done';
const ORDER: Step[] = ['hi', 'internet', 'wifi', 'key', 'review', 'launch', 'done'];
interface Out { name: string; txt: Uint8Array; sig: Uint8Array; sigName: string; result: string; staged: boolean;
  /** The device does not know this file over the network (older kernels), so only the boot card is left. */ unknown?: boolean }

function strength(pw: string): number {
  let s = 0;
  if (pw.length >= 12) s++;
  if (pw.length >= 16) s++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw) && /\d|[^A-Za-z0-9]/.test(pw)) s++;
  return s;
}

const field = { font: 'inherit', 'font-size': '16px', 'min-height': '48px', padding: '0 var(--hp-space-16)', background: 'var(--hp-surface)', color: 'var(--hp-text-primary)', border: '1px solid var(--hp-border)', 'border-radius': 'var(--hp-radius)', width: '100%', 'box-sizing': 'border-box' } as const;

const SetupApp: Component = () => {
  const [step, setStep] = createSignal<Step>('hi');
  /** What the owner picked; until then setup keeps the kind of connection the device has. */
  const [chosen, setChosen] = createSignal<'dhcp' | 'pppoe' | null>(null);
  const [user, setUser] = createSignal('');
  const [pass, setPass] = createSignal('');
  const [ssid, setSsid] = createSignal('');
  const [psk, setPsk] = createSignal('');
  const [outs, setOuts] = createSignal<Out[]>([]);
  const [busy, setBusy] = createSignal('');

  onMount(() => { void loadHealth(); startNetworkLive(); void loadOwnerKey(); void refreshUploads(); void refreshAnchor(); void refreshConfig(); });
  const [enrollMsg, setEnrollMsg] = createSignal('');
  /** Set when enrollment was refused (e.g. no data volume): setup falls back to the per-file files. */
  const [noBundle, setNoBundle] = createSignal(false);
  const [bundleDone, setBundleDone] = createSignal('');
  const [bundleLive, setBundleLive] = createSignal(false);
  // ADR 0059: a device that takes configuration bundles gets ONE wan+wifi bundle — a health-checked trial that
  // reverts by itself if the internet does not come up (wrong PPPoE login). Its policy section is left out on
  // purpose: the device keeps the per-file / boot-card firewall policy. A stored bundle verifies only against
  // the ENROLLED owner key, so setup enrolls this browser's key first.
  /** A bundle already in force: a new bundle replaces ALL of it, and setup carries no firewall section. */
  const overBundle = () => { const c = configView(); return !!c && (c.state === 'trial' || c.state === 'committed') && c.generation > 0; };
  const bundleMode = () => !sample() && !noBundle() && anchorState() === 'ok' && !!uploadView()?.types.some((t) => t.type === 'config');
  const enrolledMine = () => !!anchorView()?.owner_enrolled && anchorView()!.owner_key === ownerKey()?.pubHex;
  const otherOwner = () => !!anchorView()?.owner_enrolled && !!ownerKey() && anchorView()!.owner_key !== ownerKey()!.pubHex;
  const keyReady = () => !!ownerKey() && (!bundleMode() || enrolledMine());
  const doEnroll = async () => {
    setEnrollMsg('');
    try {
      const k = await askOwnerKey('Make the device trust this signing key?', 'This is one-shot: afterwards only settings signed with it are accepted. A factory reset keeps it; only re-flashing removes it.', 'Trust this key');
      if (!k) return;
      const p = await enrollProof();
      const r = await enroll({ public_key: p.publicKey, proof: p.proof, owner_key: k });
      if (!r.ok) { setEnrollMsg(refusedText(r.refused)); if (/DataVolume|no (artifact|configuration) store/i.test(r.refused ?? '')) setNoBundle(true); void refreshAnchor(); }
      else setEnrollMsg('Done: the device now trusts this signing key.');
    } catch (e) { setEnrollMsg(e instanceof Error ? e.message : String(e)); }
  };
  // While waiting for the restart and the trial, keep reading /api/config.
  onMount(() => { const t = setInterval(() => { if (bundleDone()) void refreshConfig(); }, 5000); onCleanup(() => clearInterval(t)); });

  const sample = () => healthChecked() && !substrate();
  const wanUp = () => networkView()?.wan?.up ?? deviceStats()?.wan?.up ?? false;
  const wanMode = () => networkView()?.wan?.mode ?? deviceStats()?.wan?.mode ?? '';
  const mode = () => chosen() ?? (!sample() && wanMode() === 'pppoe' ? 'pppoe' : 'dhcp');
  /** What this device has and setup has no fields for. Sending setup's file would end it, so the owner has to say so first. */
  const beyond = () => (sample() || chosen() ? '' : wanMode() === 'static' ? 'a fixed internet address' : networkView()?.management ? 'a management network' : '');
  const looking = () => !sample() && !wanMode() && networkState() === 'loading';
  const sees = () => (sample() ? 'I see a cable on the internet port already getting an address.'
    : looking() ? 'Checking the internet port…'
    : wanUp() ? `I see the internet port already ${{ dhcp: 'getting an address automatically', pppoe: 'online with your PPPoE login', static: 'online with a fixed address' }[wanMode()] ?? 'connected'}.`
    : 'I don’t see an internet connection on the internet port yet.');
  const asks = () => (beyond() ? `Setup cannot keep ${beyond()}. Change your settings in Advanced instead, or pick a new kind of connection here.`
    : mode() === 'pppoe' && !chosen() ? 'To keep it, type your login again: the device never shows it.'
    : wanUp() || sample() ? 'Use it as your internet?' : looking() ? '' : 'Plug the cable from your modem into the internet port, or use your ISP login.');
  const vlan = () => (sample() ? 0 : networkView()?.wan?.vlan ?? 0);

  const BLANK: WanForm = { mode: 'dhcp', ip: '', gw: '', dns: '', pppoeUser: '', pppoePass: '', vlanOn: false, vlan: '', vlanOuter: '', pcp: '', mgmtOn: false, mgmtVlan: '', mgmtIp: '', mgmtGw: '', mgmtFloor: '' };
  const wanForm = (): WanForm => ({ ...wanFormNow({ wan: sample() ? undefined : networkView()?.wan }, BLANK), mode: mode(), ip: '', gw: '', pppoeUser: user(), pppoePass: pass() });
  const wifiForm = () => ({ ssid: ssid(), psk: psk(), security: 'wpa3-transition' as const, channel: 'auto', maxClients: '' });
  const wanErrors = createMemo(() => (beyond() ? [`This device has ${beyond()}, and setup cannot keep it.`] : checkWan(wanForm())));
  const wifiErrors = createMemo(() => checkWifi(wifiForm()));
  const go = (s: Step) => setStep(s);
  const idx = () => ORDER.indexOf(step());

  const launchBundle = async () => {
    go('launch');
    try {
      setBusy('Signing your settings…');
      const h = anchorView()?.device_id ?? '';
      const dev = /^[0-9a-f]{32}$/i.test(h) && /[1-9a-f]/i.test(h) ? Uint8Array.from(h.match(/../g)!, (x) => parseInt(x, 16)) : new Uint8Array(16);
      const gen = Math.max(configView()?.generation ?? 0, configView()?.floor ?? 0) + 1;
      const b = buildBundle({ wan: fromLegacy('wan', buildWan(wanForm())), wifi: fromLegacy('wifi', buildWifi(wifiForm())) }, gen, await ownerKeyId(), dev);
      const sig = await signBundle(b);
      setBusy('Sending them to the device…');
      const r = await uploadPack('config', new File([new Uint8Array(sig), new Uint8Array(b)], 'config.pack'), () => askOwnerKey('Send your settings to the device?', 'The device checks your signature before anything changes.', 'Send'), () => undefined);
      setBundleLive(!!r.live); setBundleDone(r.text); setBusy(''); go('done');
    } catch (e) { setBusy(e instanceof Error ? e.message : String(e)); go('review'); }
  };

  const launch = async () => {
    if (bundleMode()) return launchBundle();
    go('launch');
    const res: Out[] = [];
    let files: [string, string, 'wan' | 'wifi', typeof PACKS.wan, string][];
    try {
      files = [
        ['WAN.TXT', 'WAN.SIG', 'wan', PACKS.wan, buildWan(wanForm())],
        ['WIFI.TXT', 'WIFI.SIG', 'wifi', PACKS.wifi, buildWifi(wifiForm())],
      ];
    } catch (e) { setBusy(e instanceof Error ? e.message : String(e)); go('review'); return; }
    for (const [name, sigName, type, kind, text] of files) {
      setBusy(`Signing ${name}…`);
      const txt = new TextEncoder().encode(text);
      try {
        const sig = await signPack(kind, nextGeneration(type), txt);
        if (sample()) { res.push({ name, txt, sig, sigName, result: 'signed (preview: no device)', staged: false }); continue; }
        setBusy(`Sending ${name} to the device…`);
        try {
          const r = await uploadPack(type, new File([new Uint8Array(sig), new Uint8Array(txt)], `${type}.pack`), () => askOwnerKey('Send your settings to the device?', 'The device checks your signature before anything changes.', 'Send'), () => undefined);
          res.push({ name, txt, sig, sigName, result: r.staged ? 'staged for the next restart' : 'applied', staged: true });
        } catch (e) {
          const m = e instanceof Error ? e.message : String(e);
          const unknown = /: type$/.test(m);
          res.push({ name, txt, sig, sigName, result: unknown ? 'the device can’t take it over the network yet' : m, staged: false, unknown });
        }
      } catch (e) {
        res.push({ name, txt, sig: new Uint8Array(), sigName, result: e instanceof Error ? e.message : String(e), staged: false });
      }
    }
    setOuts(res); setBusy(''); go('done');
  };

  const onlyCard = () => sample() || outs().some((o) => o.unknown);
  const allStaged = () => outs().length > 0 && outs().every((o) => o.staged);

  return (
    <div class="setup-wrap">
      <header class="setup-head">
        <Show when={idx() > 0 && idx() < 5} fallback={<span role="img" aria-label="HookProbe"><Logo width={128} /></span>}>
          <button class="hp-btn" style={{ 'min-height': '44px', border: 0, background: 'none' }} onClick={() => go(ORDER[idx() - 1])} aria-label="Back">← Back</button>
        </Show>
        <ol class="setup-dots" aria-label={`Step ${Math.min(Math.max(idx(), 1), 4)} of 4`}>
          <For each={[1, 2, 3, 4]}>{(i) => <li class={i <= Math.min(idx(), 4) ? 'is-on' : ''} />}</For>
        </ol>
      </header>
      <SampleDataNotice />
      <ApproveSheet />

      <main class="setup-main">
        <Show when={step() !== 'done'}><LockedNotice restart /></Show>
        <Show when={step() === 'hi'}>
          <div class="setup-grow" />
          <div class="setup-orb" role="img" aria-label="HookProbe" />
          <h1 class="setup-h1">Hi. Let's get you online.</h1>
          <p class="setup-p">Your internet, your Wi-Fi name and password, and a signing key that keeps your settings yours. Your internet and Wi-Fi do not change until you tap Launch.</p>
          <div class="setup-grow" />
          <button class="hp-btn hp-btn--primary setup-cta" disabled={lockedWhy() !== null} onClick={() => go('internet')}>Start</button>
        </Show>

        <Show when={step() === 'internet'}>
          <p class="l0-label">Step 1 of 4 · Internet</p>
          <div class="setup-bubble" role="status">{sees()} {asks()}</div>
          <Show when={mode() === 'pppoe' && !beyond()}>
            <label class="l0-card-sub">PPPoE username<input style={field} value={user()} onInput={(e) => setUser(e.currentTarget.value)} autocomplete="off" placeholder="from your ISP letter" /></label>
            <label class="l0-card-sub">PPPoE password<input style={field} type="password" value={pass()} onInput={(e) => setPass(e.currentTarget.value)} autocomplete="new-password" /></label>
            <For each={wanErrors()}>{(e) => <p class="plan-diff-warn" style={{ margin: 0 }}>{e}</p>}</For>
          </Show>
          <div class="setup-grow" />
          <Show when={vlan() > 0 && !beyond()}><p class="pcard-note">Your provider's VLAN {vlan()} is kept.</p></Show>
          <Show when={!beyond()} fallback={
            <>
              <a class="hp-btn hp-btn--primary setup-cta" href="/network/wan/advanced">Open Advanced settings</a>
              <button class="hp-btn setup-cta" onClick={() => setChosen('dhcp')}>Use automatic instead</button>
              <button class="hp-btn setup-cta" onClick={() => setChosen('pppoe')}>I have a PPPoE login</button>
            </>
          }>
            <Show when={mode() === 'dhcp'} fallback={
              <button class="hp-btn hp-btn--primary setup-cta" disabled={wanErrors().length > 0} onClick={() => go('wifi')}>Continue</button>
            }>
              <button class="hp-btn hp-btn--primary setup-cta" disabled={looking()} onClick={() => go('wifi')}>{(wanUp() && wanMode() === 'dhcp') || sample() ? 'Yes, use it' : 'Continue with automatic'}</button>
            </Show>
            <button class="hp-btn setup-cta" onClick={() => setChosen(mode() === 'pppoe' ? 'dhcp' : 'pppoe')}>{mode() === 'pppoe' ? 'Use automatic instead' : 'I have a PPPoE login'}</button>
            <a class="setup-link" href="/network/wan/advanced">Advanced (static address, VLANs)</a>
          </Show>
        </Show>

        <Show when={step() === 'wifi'}>
          <p class="l0-label">Step 2 of 4 · Wi-Fi</p>
          <div class="setup-bubble">Name your Wi-Fi and pick a password.</div>
          <label class="l0-card-sub">Wi-Fi name<input style={field} value={ssid()} onInput={(e) => setSsid(e.currentTarget.value)} placeholder={networkView()?.wifi?.ssid ?? 'HookProbe-Home'} /></label>
          <label class="l0-card-sub">Password<input style={field} type="password" value={psk()} onInput={(e) => setPsk(e.currentTarget.value)} placeholder="At least 12 characters" autocomplete="new-password" /></label>
          <div class="setup-meter" role="img" aria-label={`Password strength ${strength(psk())} of 3`}>
            <For each={[1, 2, 3]}>{(i) => <span class={i <= strength(psk()) ? 'is-on' : ''} />}</For>
          </div>
          <Show when={ssid() || psk()}><For each={wifiErrors()}>{(e) => <p class="plan-diff-warn" style={{ margin: 0 }}>{e}</p>}</For></Show>
          <p class="pcard-note">WPA3 for devices that support it, WPA2 for the rest.</p>
          <div class="setup-grow" />
          <button class="hp-btn hp-btn--primary setup-cta" disabled={wifiErrors().length > 0} onClick={() => go('key')}>Continue</button>
        </Show>

        <Show when={step() === 'key'}>
          <p class="l0-label">Step 3 of 4 · Your key</p>
          <div class="setup-bubble">Create your signing key. Big changes — like your internet login or Wi-Fi — only apply when you sign them with this key.</div>
          <SigningKeyPanel compact replace={bundleMode() && otherOwner()} />
          <Show when={bundleMode() && ownerKey() && !enrolledMine() && !otherOwner()}>
            <div class="setup-bubble" aria-label="Enroll">Now make the device trust this signing key. It's one-shot: from then on only settings signed with it are accepted. A factory reset keeps it; only re-flashing removes it.</div>
            <button class="hp-btn setup-cta" disabled={!backupOk()} onClick={() => void doEnroll()}>Make the device trust this key</button>
            <Show when={!backupOk()}><p class="gate-reason" style={{ margin: 0 }}>Check your backup above first.</p></Show>
          </Show>
          <Show when={bundleMode() && otherOwner()}>
            <p class="plan-diff-warn" role="alert" style={{ margin: 0 }}>This device already trusts a different signing key ({anchorView()!.owner_key!.slice(0, 8)}…). Choose "Import a backup" above and give it that key's file.</p>
          </Show>
          <Answer text={enrollMsg()} style={{ margin: 0 }} />
          <div class="setup-grow" />
          <button class="hp-btn hp-btn--primary setup-cta" disabled={!keyReady()} onClick={() => go('review')}>Continue</button>
        </Show>

        <Show when={step() === 'review'}>
          <p class="l0-label">Step 4 of 4 · Review</p>
          <div class="setup-bubble">Here's what I'll set up. Your internet and Wi-Fi do not change until you tap Launch.</div>
          <Show when={busy()}><p class="plan-diff-warn" role="alert" style={{ margin: 0 }}>{busy()}</p></Show>
          <div class="plan-diff-lines">
            <div class="plan-diff-line plan-diff-line--added"><span class="plan-diff-mark">+</span>internet: {mode() === 'pppoe' ? `PPPoE as ${user()}` : 'automatic (DHCP)'}{vlan() ? ` · VLAN ${vlan()}` : ''}</div>
            <div class="plan-diff-line plan-diff-line--added"><span class="plan-diff-mark">+</span>wifi: "{ssid()}" · WPA3 + WPA2</div>
            <div class="plan-diff-line plan-diff-line--added"><span class="plan-diff-mark">+</span>signed with your key {ownerKey()?.pubHex.slice(0, 8)}…</div>
          </div>
          <p class="pcard-note" style={{ margin: 0 }}>{restNote()}</p>
          <Show when={bundleMode()} fallback={
            <p class="setup-p" style={{ 'font-size': '14px' }}>The new settings apply when the device restarts. Afterwards, join "{ssid()}" with your new password.</p>
          }>
            <p class="setup-p" style={{ 'font-size': '14px' }}>The device tries these settings first. If the internet doesn't come up (for example a wrong PPPoE password), it goes back to the previous settings by itself.</p>
            <p class="setup-p" style={{ 'font-size': '14px' }}><b>If it tries them at once, you have 5 minutes:</b> join "{ssid()}" with your new password, open this page again and press <b>Keep it</b>. Without that everything goes back, even when the internet works. If it waits for a restart, it does not check the Wi-Fi, so read its name and password once more now. The next page says which of the two it is.</p>
          </Show>
          <div class="setup-grow" />
          <Show when={bundleMode() && overBundle()}>
            <p class="plan-diff-warn" role="alert" style={{ margin: 0 }}>This device already runs a signed configuration (generation {configView()!.generation}). Setup sends only internet and Wi-Fi, which would remove its firewall. Change settings in Get Online → Advanced instead, where all three go together.</p>
          </Show>
          <For each={wanErrors()}>{(e) => <p class="plan-diff-warn" role="alert" style={{ margin: 0 }}>{e} Go back to Internet.</p>}</For>
          <button class="hp-btn hp-btn--primary setup-cta" disabled={(bundleMode() && overBundle()) || wanErrors().length > 0} onClick={() => void launch()}>Launch</button>
        </Show>

        <Show when={step() === 'launch'}>
          <div class="setup-grow" />
          <div class="setup-orb setup-orb--busy" role="img" aria-label="Working" />
          <h1 class="setup-h1">Setting things up…</h1>
          <p class="setup-p" role="status">{busy()}</p>
          <div class="setup-grow" />
        </Show>

        <Show when={step() === 'done' && bundleDone()}>
          <div class="setup-orb setup-orb--done" role="img" aria-label="Done"><Icon name="check" size={32} /></div>
          <h1 class="setup-h1">{bundleLive() ? 'Trying your settings now.' : 'Ready. Restart to try your settings.'}</h1>
          <p class="setup-p">{bundleDone()}</p>
          <p class="setup-p" style={{ 'font-size': '14px' }}>{bundleLive() ? 'Join' : 'After the restart, join'} "{ssid()}" with your new password and come back to this page: it shows the trial and a countdown. Mission Control stays reachable on the device's Wi-Fi during the trial.</p>
          <Show when={!bundleLive()}><RestartButton primary label="Restart and try them" /></Show>
          <ConfigBanners />
          <Show when={configView()?.state === 'committed'}><p class="go-state--up" role="status" style={{ margin: 0, 'font-weight': 600 }}><Icon name="check" inline /> Kept: you're online with your new settings.</p></Show>
          <div class="setup-grow" />
          <a class="hp-btn hp-btn--primary setup-cta" href="/">Open HookProbe</a>
        </Show>

        <Show when={step() === 'done' && !bundleDone()}>
          <Show when={allStaged()} fallback={
            <>
              <h1 class="setup-h1" style={{ 'font-size': '24px' }}>Your settings are signed.</h1>
              <For each={outs()}>{(o) => <p class="l0-card-sub" style={{ margin: 0 }}>{o.name}: {o.result}</p>}</For>
              <p class="setup-p" style={{ 'font-size': '14px' }}>{sample() ? 'Preview: no device is connected.' : onlyCard() ? 'This device can’t take them over the network yet.' : 'The device did not take them; the reason is above. Try again, or use the files:'} Copy these files to the device's boot card, replacing the old ones, then restart it.</p>
              <Show when={!onlyCard()}><button class="hp-btn hp-btn--primary" onClick={() => go('review')}>Try again</button></Show>
              <div style={{ display: 'grid', gap: '8px' }}>
                <For each={outs().filter((o) => o.sig.length)}>{(o) => (
                  <div style={{ display: 'flex', gap: '8px' }}>
                    <button class="hp-btn" style={{ flex: 1 }} onClick={() => download(o.name, o.txt, 'text/plain')}>{o.name}</button>
                    <button class="hp-btn" style={{ flex: 1 }} onClick={() => download(o.sigName, o.sig)}>{o.sigName}</button>
                  </div>
                )}</For>
              </div>
            </>
          }>
            <div class="setup-grow" />
            <div class="setup-orb setup-orb--done" role="img" aria-label="Done"><Icon name="check" size={32} /></div>
            <h1 class="setup-h1">Ready. Restart to go online.</h1>
            <p class="setup-p">Your internet and Wi-Fi settings are staged. After the restart, join "{ssid()}". You can change any of this later in Get Online.</p>
            <RestartButton primary label="Restart and go online" />
          </Show>
          <div class="setup-grow" />
          <a class="hp-btn hp-btn--primary setup-cta" href="/">Open HookProbe</a>
        </Show>
      </main>
    </div>
  );
};

export default SetupApp;
