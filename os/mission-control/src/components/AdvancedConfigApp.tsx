/**
 * AdvancedConfigApp — Advanced signed configuration (wireframes "Advanced · Internet / Wi-Fi /
 * Firewall and routes / Review, sign, upload, apply"; ADR 0058; requirements doc §Configuration
 * journey). One app, three sections, each a real route:
 *   internet  /network/wan/advanced  → WAN.TXT
 *   wifi      /network/wifi          → WIFI.TXT
 *   firewall  /protect/policies      → POLICY.TXT (4096 B)
 *
 * Build in a form (validated exactly as the device parses) → see the exact file → review the diff
 * against what the device reports → sign in this browser (Ed25519, byte-identical to policy-sign.py)
 * → upload (`/api/upload`, type wan | wifi | policy; applies at the next boot, previous generation kept)
 * → when the device cannot take the file over the network yet (ADR 0058 D1 not served), it says so and
 * the two signed files are offered for the boot card. Nothing here applies a change without the owner's
 * signature; the device re-verifies everything.
 */
import WifiDriverStatus from './WifiDriverStatus';
import WifiCalibration from './WifiCalibration';
import { type Component, For, Show, createEffect, createMemo, createSignal, onMount, untrack } from 'solid-js';
import { substrate } from '../store/mock';
import { healthChecked } from '../store/health';
import { networkView, startNetworkLive } from '../store/networkLive';
import { uploadView, refreshUploads, uploadPack } from '../store/packUpload';
import { ownerKey, loadOwnerKey, signPack, signPolicy, signBundle, ownerKeyId, PACKS, download } from '../store/signing';
import {
  buildWan, checkWan, buildWifi, checkWifi, buildPolicyText, parsePolicyText, checkPolicy, checkLogServer, logServerOf, withLogServer, NO_LOG_SERVER, wanFormFrom, wifiFormFrom, unknownKeys, WAN_KEYS, WIFI_KEYS, stagePolicy, lineDiff,
  type WanForm, type WifiForm, type PolicyForm, type AclRow, wanFormNow, wanNow,
} from '../store/configBuild';
import AppShell, { normPath } from './AppShell';
import Drawer from './Drawer';
import SigningKeyPanel from './SigningKeyPanel';
import RestartButton from './RestartButton';
import { approve, askOwnerKey } from '../store/approve';
import { buildBundle, fromLegacy } from '../store/hqcfg';
import { bundleInForce, takesBundles, bundleGen, deviceIdHex, deviceIdBytes, unreported } from '../store/bundle';
import { configView, refreshConfig, restNote } from '../store/configState';
import { anchorState, anchorView, refreshAnchor } from '../store/anchor';
import Icon from './Icon';
import PlanStep from './PlanStep';

type Sec = 'internet' | 'wifi' | 'firewall';
const SECS: [Sec, string, string][] = [['internet', 'Internet', '/network/wan/advanced'], ['wifi', 'Wi-Fi', '/network/wifi'], ['firewall', 'Firewall and routes', '/protect/policies']];
const FILE: Record<Sec, { name: string; sig: string; type: string }> = {
  internet: { name: 'WAN.TXT', sig: 'WAN.SIG', type: 'wan' },
  wifi: { name: 'WIFI.TXT', sig: 'WIFI.SIG', type: 'wifi' },
  firewall: { name: 'POLICY.TXT', sig: 'POLICY.SIG', type: 'policy' },
};
const secFor = (p: string): Sec => (p.startsWith('/network/wifi') ? 'wifi' : p.startsWith('/protect/policies') ? 'firewall' : 'internet');
const field = { font: 'inherit', 'font-size': '16px', 'min-height': '44px', padding: '0 12px', background: 'var(--hp-surface)', color: 'var(--hp-text-primary)', border: '1px solid var(--hp-border)', 'border-radius': 'var(--hp-radius)', width: '100%', 'box-sizing': 'border-box' } as const;
/** Table cells: the field look, compact (the wide padding cut values to "MGM" / "a"). */
const cell = { ...field, 'min-height': '36px', padding: '0 8px', 'font-size': '14px' };
/** Solid applies static style keys before a spread, so `{ ...cell, width }` kept width:100%; build the object first. */
const cellW = (width: string) => ({ ...cell, width });

const EXAMPLE_ONLY = 'These rules are only an example. Change them to what you want before you sign them.';

type Step = 'review' | 'sign' | 'upload' | 'done' | 'card';

const AdvancedConfigApp: Component<{ path?: string }> = (props) => {
  const [sec, setSec] = createSignal<Sec>(secFor(props.path ?? '/network/wan/advanced'));
  const [wan, setWan] = createSignal<WanForm>({ mode: 'dhcp', ip: '', gw: '', dns: '', pppoeUser: '', pppoePass: '', vlanOn: false, vlan: '', vlanOuter: '', pcp: '', mgmtFloor: '', mgmtOn: false, mgmtVlan: '', mgmtIp: '', mgmtGw: '' });
  const [wifi, setWifi] = createSignal<WifiForm>({ ssid: '', psk: '', security: 'wpa3-transition', channel: 'auto', maxClients: '' });
  const [pol, setPol] = createSignal<PolicyForm>({
    prefixes: [{ name: 'ADMIN', seq: '10', action: 'permit', prefix: '10.0.99.0/24', ge: '', le: '' }],
    acls: [{ name: 'MGMT_IN', seq: '10', action: 'allow', proto: 'tcp', src: 'pl:ADMIN', dst: 'any', port: '443' }],
    defaults: [{ name: 'MGMT_IN', action: 'drop' }],
    binds: [{ iface: 'mgmt', kind: 'acl', dir: 'in', name: 'MGMT_IN' }],
    routes: [{ dst: '0.0.0.0/0', from: '', via: 'wan', gw: '', metric: '10' }],
  });
  // The device does not report its firewall text, so the form starts from an EXAMPLE. It is only ever signed when
  // the owner actually edits it: a bundle carries a policy section only then (a bundle is the complete
  // configuration for the sections it carries; without one the device keeps its own firewall).
  // "Edited" = differs from where the form started (the example, or the firewall in force once prefilled).
  const [polBase, setPolBase] = createSignal(JSON.stringify(pol()));
  const [wanTouched, setWanTouched] = createSignal(false);
  const [wifiTouched, setWifiTouched] = createSignal(false);
  const editWan = (v: WanForm) => { setWanTouched(true); setWan(v); };
  const editWifi = (v: WifiForm) => { setWifiTouched(true); setWifi(v); };
  const carry = (k: 'wan' | 'wifi') => { const sec = configView()?.sections; return !sec || !!sec[k]?.present || (k === 'wan' ? wanTouched() : wifiTouched()); };
  const polDirty = () => JSON.stringify(pol()) !== polBase();
  // The bundle in force, as the device reports it (kernel #1055): the editors start from it, and an untouched
  // firewall is re-sent verbatim (byte-for-byte), never rebuilt.
  const devPolicy = () => (configView()?.sections?.policy?.present ? configView()!.policy_text ?? null : null);
  const [polEditable, setPolEditable] = createSignal(true);
  // The log server is one line of the policy, kept apart from the rules: setting it sends neither the example rules nor
  // rules that this editor cannot read, and leaves those in force as they are.
  const [logServer, setLogServer] = createSignal(NO_LOG_SERVER);
  const [logBase, setLogBase] = createSignal(NO_LOG_SERVER);
  const logDirty = () => JSON.stringify(logServer()) !== JSON.stringify(logBase()) && !!(logServer().ip.trim() || logBase().ip);
  /** Why it cannot be set here. A policy section replaces the POLICY.TXT of the boot card as a whole (`load_policy_to`), and the
   *  device says only that such a file is there, not what is in it. */
  const logBlocked = (): string => (configView()?.sections?.policy?.present ? (devPolicy() ? '' : 'The device did not send its firewall, and a change from here would remove it. Reload the page.')
    : networkView()?.policy?.state === 'none' ? ''
    : networkView()?.policy ? 'This device has a firewall file from its boot card, and a change from here would replace all of it. Add the log server to that file, or set the whole firewall here first.'
    : 'The device does not say whether it has a firewall file, so this cannot be changed safely here.');
  /** The policy to send, or null when there is nothing in it: the rules (edited, or in force), and the log server. */
  const policyOut = (): string | null => {
    if (!polDirty() && !logDirty()) return devPolicy();
    const t = withLogServer(polDirty() ? buildPolicyText(pol()) : devPolicy() ?? 'HQPOL1\n', logServer());
    return t.replace(/^HQPOL1\n/, '').trim() ? t : null;
  };
  const [fromDevice, setFromDevice] = createSignal(false);
  // Both forms start from today's settings: the bundle in force when the device sends its keys, else what it is running
  // now. Either answer may come first or late, so what the owner has already changed on the page stays on top.
  let wanStart = wan(), wifiStart = wifi();
  const under = <T extends object>(now: T, form: T, start: T): T => ({ ...now, ...Object.fromEntries(Object.entries(form).filter(([k, v]) => v !== start[k as keyof T])) });
  const loadWan = (now: WanForm) => { setWan(under(now, wan(), wanStart)); wanStart = now; };
  const loadWifi = (now: WifiForm) => { setWifi(under(now, wifi(), wifiStart)); wifiStart = now; };
  let wanFilled = false, wifiFilled = false;
  createEffect(() => {
    const c = configView();
    if (!c || fromDevice() || (!c.wan_keys && !c.wifi_keys && !c.sections)) return;
    setFromDevice(true);
    untrack(() => {
      if (c.wan_keys) { wanFilled = true; loadWan(wanFormFrom(c.wan_keys)); }
      if (c.wifi_keys) { wifiFilled = true; loadWifi(wifiFormFrom(c.wifi_keys)); }
      const t = devPolicy();
      // Edits of the example give way: they were made on rules that this device does not have.
      if (t) { setLogBase(logServerOf(t)); if (!logServer().ip) setLogServer(logServerOf(t)); const parsed = parsePolicyText(withLogServer(t, NO_LOG_SERVER)); if (parsed) { setPol(parsed); setPolBase(JSON.stringify(parsed)); } else setPolEditable(false); }
    });
  });
  createEffect(() => {
    const n = networkView();
    if (!n?.available) return;
    untrack(() => {
      if (!wanFilled && (n.wan || n.management)) { wanFilled = true; loadWan(wanFormNow(n, wanStart)); }
      if (!wifiFilled && n.wifi) { wifiFilled = true; loadWifi({ ...wifiStart, ssid: n.wifi.ssid, security: /wpa3/i.test(n.wifi.security) ? 'wpa3-transition' : 'wpa2' }); }
    });
  });
  const [gen, setGen] = createSignal('');
  const [open, setOpen] = createSignal(false);
  const [step, setStep] = createSignal<Step>('review');
  const [signed, setSigned] = createSignal<{ txt: Uint8Array; sig: Uint8Array } | null>(null);
  const [msg, setMsg] = createSignal('');

  onMount(() => {
    setSec(secFor(normPath(location.pathname)));
    window.addEventListener('popstate', () => setSec(secFor(normPath(location.pathname))));
    void refreshConfig(); void refreshAnchor();
    startNetworkLive(); void refreshUploads(); void loadOwnerKey();
  });

  const sample = () => healthChecked() && !substrate();
  /** The firewall form still shows the built-in example: signing it would replace the owner's firewall with it. */
  const exampleOnly = () => sec() === 'firewall' && !polDirty() && !logDirty() && !devPolicy();

  // The builders refuse (throw) rather than emit a file the device would reject; show that as a problem.
  const built = createMemo(() => {
    try { return { t: sec() === 'internet' ? buildWan(wan()) : sec() === 'wifi' ? buildWifi(wifi()) : policyOut() ?? buildPolicyText(pol()), err: '' }; }
    catch (e) { return { t: '', err: e instanceof Error ? e.message : String(e) }; }
  });
  const text = () => built().t;
  const logProblems = (): string[] => (logDirty() ? [...(logBlocked() ? [`Log server: ${logBlocked()}`] : []), ...checkLogServer(logServer(), networkView()?.lan?.cidr, !!networkView()?.management || wan().mgmtOn)] : []);
  const errors = createMemo(() => {
    const e = sec() === 'internet' ? checkWan(wan()) : sec() === 'wifi' ? checkWifi(wifi()) : [...(polDirty() || !logDirty() ? checkPolicy(pol()) : []), ...logProblems()];
    return built().err && !e.length ? [...e, built().err] : e;
  });
  const nowWan = createMemo(() => {
    const n = networkView(), keys = configView()?.wan_keys;
    if (!n?.available || (!keys && !n.wan)) return null;
    try { return wanNow(keys, n, wan()); } catch { return null; }
  });
  /** What the device reports today, as the same file (for the review diff). */
  const current = createMemo(() => {
    const n = networkView();
    if (!n?.available) return '';
    if (sec() === 'internet') return nowWan()?.text ?? '';
    // the channel only when the signed settings name one: `n.wifi.channel` is where the radio is now (see `wifiNow`, store/bundle.ts)
    if (sec() === 'wifi' && n.wifi) { const ch = configView()?.wifi_keys?.channel; return `ssid=${n.wifi.ssid}\npsk=(current)\n${ch ? `channel=${ch}\n` : ''}`; }
    return '';
  });
  const activeGen = () => {
    if (sec() === 'firewall') return networkView()?.policy?.generation ?? 0;
    return uploadView()?.types.find((t) => t.type === FILE[sec()].type)?.generation ?? 0;
  };
  const genNum = () => (gen().trim() ? Number(gen()) : activeGen() + 1);

  const sign = async () => {
    setMsg('');
    try {
      const txt = sec() === 'firewall' ? stagePolicy(text()) : new TextEncoder().encode(text());
      const sig = sec() === 'firewall' ? await signPolicy(genNum(), txt) : await signPack(sec() === 'internet' ? PACKS.wan : PACKS.wifi, genNum(), txt);
      setSigned({ txt, sig });
      setStep(sample() ? 'card' : 'upload');
    } catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
  };

  const [staged, setStaged] = createSignal(true);
  const upload = async () => {
    const s = signed(); if (!s) return;
    setMsg('');
    try {
      const container = new File([new Uint8Array(s.sig), new Uint8Array(s.txt)], `${FILE[sec()].type}.pack`);
      const r = await uploadPack(FILE[sec()].type, container, () => askOwnerKey('Send this file to the device?', 'It changes how the device connects. The device checks your signature first.', 'Send'), () => undefined);
      setStaged(r.staged);
      setMsg(`${r.text} The previous generation is kept: Administration → Signed packs can roll back to it.`);
      setStep('done');
    } catch (e) {
      const m = e instanceof Error ? e.message : String(e);
      // "type" = this kernel does not accept this file over the network yet (ADR 0058 D1 not served):
      // only then is the boot card the way. Any other refusal (signature, generation…) is the answer.
      if (/: type$/.test(m)) { setMsg(`The device answered that it doesn't accept ${FILE[sec()].name} over the network yet.`); setStep('card'); }
      else setMsg(m);
    }
  };

  // ── All three together: one HQCFG1 bundle (ADR 0059). A bundle is the COMPLETE configuration for
  // internet + Wi-Fi + firewall, applied as a health-checked trial; the device never reveals stored
  // secrets, so the PPPoE password and Wi-Fi passphrase must be typed again here.
  const [bOpen, setBOpen] = createSignal(false);
  const [bMsg, setBMsg] = createSignal('');
  const [bLive, setBLive] = createSignal(false);
  const [bNeedsConfirm, setBNeedsConfirm] = createSignal(false);
  const [bStep, setBStep] = createSignal<'review' | 'done' | 'files'>('review');
  /** Board AdvApply's progress: 0 Review · 1 Sign · 2 Send and check · 3 Apply live · 4 Trial. */
  const [bPhase, setBPhase] = createSignal(0);
  const [bFiles, setBFiles] = createSignal<{ bin: Uint8Array; sig: Uint8Array } | null>(null);
  /** Bind the bundle to this device when it reports its id (it then refuses the bundle on any other device). */
  // An all-zero id means 'any device' in HQCFG1 (and is what a device without an identity reports), so it is
  // treated as no id: the bundle stays unbound and the drawer says so.
  /** After enrollment the device accepts internet / Wi-Fi / firewall / bundle files ONLY when signed by its
   *  owner key (vendor- or other-key signatures are refused; a factory reset keeps the owner key). */
  const keyMismatch = () => { const a = anchorView(); return !!(a?.owner_enrolled && a.owner_key && ownerKey() && a.owner_key !== ownerKey()!.pubHex); };
  /** A device that takes its settings over the network and trusts no owner key yet: it would refuse what is signed here, so this page
   *  offers that step too. A new owner comes here from the first page of setup, before the key exists. */
  const untrusted = () => !sample() && takesBundles() && anchorState() === 'ok' && anchorView()?.can === 'enroll' && !anchorView()!.owner_enrolled && !(ownerKey() && anchorView()!.vendor_key === ownerKey()!.pubHex);
  /** A single file is checked with the image's key until then; a device without one takes it from anybody. */
  const untrustedFile = () => untrusted() && !!anchorView()!.vendor_key;
  const MismatchNote = () => (
    <p class="plan-diff-warn" role="alert" style={{ margin: 0 }}>This device only accepts settings signed with the signing key it trusts ({anchorView()!.owner_key!.slice(0, 8)}…), and the key in this browser is a different one, so the device would refuse anything signed here. <a href="/admin/identity">Import that key's backup</a> in Administration → Signing key.</p>
  );
  /** A configuration bundle in force: the device refuses single-file wan / wifi / policy uploads (ADR 0059). */
  const bundleProblems = createMemo(() => {
    const e: string[] = [];
    if (carry('wan')) checkWan(wan()).forEach((x) => e.push(`Internet: ${x}`));
    if (carry('wifi')) checkWifi(wifi()).forEach((x) => e.push(`Wi-Fi: ${x}`));
    if (!carry('wan') && !carry('wifi') && !polDirty() && !logDirty() && !devPolicy()) e.push('Nothing to send: change a setting first.');
    e.push(...logProblems());
    if (polDirty()) checkPolicy(pol()).forEach((x) => e.push(`Firewall: ${x}`));
    // A bundle is the WHOLE configuration (metal, 12 Nov): over a bundle in force, a section left out is REMOVED,
    // not kept. The device does not report the firewall in force, so the owner must supply it.
    else if (bundleInForce() && !configView()?.sections) e.push('Firewall: a configuration bundle is in force, and a new bundle replaces all of it. This device does not report the firewall in force, so include the firewall you want (edit the Firewall tab): leaving it out removes it.');
    // the same for a section in force that the device did not send, unless the owner fills it in here
    const hidden = unreported().filter((x) => !(x === 'firewall' ? polDirty() : x === 'internet' ? wanTouched() : wifiTouched()));
    if (hidden.length) e.push(`This device did not send its ${hidden.join(' and ')} settings in force, and a bundle from here would remove or replace them. Reload the page, or fill that part in yourself.`);
    // a key the device reports that this editor cannot carry would be DROPPED by a bundle (it is the whole configuration)
    const lost = [...(carry('wan') ? unknownKeys(configView()?.wan_keys, WAN_KEYS).map((k) => `internet "${k}"`) : []), ...(carry('wifi') ? unknownKeys(configView()?.wifi_keys, WIFI_KEYS).map((k) => `Wi-Fi "${k}"`) : [])];
    if (lost.length) e.push(`This device has settings this editor cannot keep (${lost.join(', ')}); a bundle from here would remove them. Change them with a signed file made offline instead.`);
    if (carry('wan') && wan().mode === 'pppoe' && (!wan().pppoePass || wan().pppoePass === '(current)')) e.push('Internet: type the PPPoE password again (the device never shows it).');
    if (carry('wifi') && !wifi().psk) e.push('Wi-Fi: type the Wi-Fi password again (the device never shows it).');
    return e;
  });
  /** A bundle carries the sections in force plus the ones you edit; a section the bundle in force does not have (the
   *  bench: no Wi-Fi section, its Wi-Fi from the per-file WIFI.TXT) is left out, so it keeps its per-file settings and
   *  is not moved into the bundle (metal MB27). Older kernels without `sections`: every section, as before. */
  const bundleSections = (): { wan?: string; wifi?: string; policy?: string } => ({
    ...(carry('wan') ? { wan: fromLegacy('wan', buildWan(wan())) } : {}),
    ...(carry('wifi') ? { wifi: fromLegacy('wifi', buildWifi(wifi())) } : {}),
    ...(policyOut() ? { policy: fromLegacy('policy', policyOut()!) } : {}) });
  /** A section as the device has it in force (same canonical form as the bundle), or null when not reported. */
  const mask = (t: string) => t.replace(/(pppoe_pass|psk)=.*/g, '$1=••••••••');
  const inForce = (k: 'wan' | 'wifi' | 'policy'): string | null => {
    const c = configView(); if (!c?.sections?.[k]?.present) return null;
    try {
      if (k === 'policy') return c.policy_text ? fromLegacy('policy', c.policy_text) : null;
      if (k === 'wan') return c.wan_keys ? fromLegacy('wan', buildWan({ ...wanFormFrom(c.wan_keys), pppoePass: 'x' })) : null;
      return c.wifi_keys ? fromLegacy('wifi', buildWifi({ ...wifiFormFrom(c.wifi_keys), psk: 'xxxxxxxx' })) : null;
    } catch { return null; }
  };
  /** Board AdvApply "Preview the change": what the bundle removes and adds per section (secrets masked on both sides). */
  const sectionDiff = (k: 'wan' | 'wifi' | 'policy') => {
    let now = ''; try { now = mask(bundleSections()[k] ?? ''); } catch { return null; }
    const was = inForce(k); if (was === null) return null;
    const a = mask(was).split('\n').filter(Boolean), b = now.split('\n').filter(Boolean);
    const left = [...a], added: string[] = [];
    for (const l of b) { const i = left.indexOf(l); if (i >= 0) left.splice(i, 1); else added.push(l); }
    return { removed: left, added, same: b.length - added.length };
  };
  const applyBundle = async () => {
    setBMsg('');
    try {
      setBPhase(1);
      const b = buildBundle(bundleSections(), bundleGen(), await ownerKeyId(), deviceIdBytes());
      const sig = await signBundle(b);
      setBFiles({ bin: b, sig });
      if (sample() || !takesBundles()) { setBStep('files'); return; }
      const r = await uploadPack('config', new File([new Uint8Array(sig), new Uint8Array(b)], 'config.pack'), () => askOwnerKey('Send the bundle to the device?', 'It replaces the sections it carries, then runs as a trial.', 'Send'),
        (st) => setBPhase(st === 'activate' || st === 'done' ? 3 : 2));
      setBLive(!!r.live); setBNeedsConfirm(!!r.needsConfirm); setBMsg(r.text); setBStep('done'); setBPhase(r.live ? 4 : 3);
      void refreshConfig(); void refreshUploads(); // the trial banner (and its Keep button) and the next generation, now
    } catch (e) { setBPhase(0); setBMsg(e instanceof Error ? e.message : String(e)); }
  };

  const startApply = () => { setStep('review'); setSigned(null); setMsg(''); setOpen(true); };
  /** Template "block device-to-device": replaces the LAN_IN list, so when that list already has rules it says which
   *  ones go and asks first (it used to drop them silently). The device does not report its LAN range: check the subnet. */
  const [tmplNote, setTmplNote] = createSignal('');
  /** The LAN range for templates: what the device reports (heqk #1140), else the factory default to check. */
  const lanCidr = () => networkView()?.lan?.cidr || '10.99.0.0/24';
  const applyTemplate = async () => {
    const gone = pol().acls.filter((a) => a.name === 'LAN_IN');
    if (gone.length && !(await approve({ title: 'Replace the LAN_IN rules?', destructive: true, confirm: 'Replace them',
      body: `The template replaces the ${gone.length} LAN_IN rule${gone.length === 1 ? '' : 's'} in the editor:\n${gone.map((a) => `· ${a.action} ${a.proto} ${a.src} → ${a.dst}${a.port ? ` port ${a.port}` : ''}`).join('\n')}\n\nNothing is sent until you review and apply.` }))) return;
    setPol({
      ...pol(),
      acls: [...pol().acls.filter((a) => a.name !== 'LAN_IN'), { name: 'LAN_IN', seq: '10', action: 'block', proto: 'any', src: lanCidr(), dst: lanCidr(), port: '' }, { name: 'LAN_IN', seq: '20', action: 'allow', proto: 'any', src: 'any', dst: 'any', port: '' }],
      binds: [...pol().binds.filter((b) => !(b.iface === 'lan' && b.kind === 'acl')), { iface: 'lan', kind: 'acl', dir: 'in', name: 'LAN_IN' }],
    });
    setTmplNote(networkView()?.lan?.cidr ? `Template added for your LAN, ${lanCidr()} (as this device reports it).` : `Template added. Check the subnet (${lanCidr()}): this device does not report its LAN range.`);
  };
  const setAcl = (i: number, patch: Partial<AclRow>) => setPol({ ...pol(), acls: pol().acls.map((a, j) => (j === i ? { ...a, ...patch } : a)) });

  return (
    <AppShell path={props.path ?? '/network/wan/advanced'}>
      <main class="pro-main" aria-label="Advanced settings">
        <div class="pro-head">
          <div>
            <p class="pro-crumb"><a href="/network/wan">Get Online</a> / Advanced</p>
            <h1 class="pro-title">Advanced settings</h1>
            <p class="pro-sub">{takesBundles()
              ? 'Changes are signed with your key and apply live, without a restart, as a short trial: they keep themselves when everything works, or switch back by themselves. Only options this device supports are shown.'
              : 'Changes here are signed with your key and apply on the next reboot. Only options this device supports are shown.'}</p>
          </div>
        </div>
        <nav class="tabs" aria-label="Advanced sections">
          <For each={SECS}>{([s, label, href]) => <a class="tab" href={href} onClick={(e) => { e.preventDefault(); history.pushState(null, '', href); setSec(s); setOpen(false); }} aria-current={sec() === s ? 'page' : undefined} aria-selected={sec() === s} style={{ display: 'inline-flex', 'align-items': 'center', 'text-decoration': 'none' }}>{label}</a>}</For>
        </nav>

        <div class={`tl adv-grid${sec() === 'firewall' ? ' adv-grid--wide' : ''}`}>
          <section style={{ display: 'flex', 'flex-direction': 'column', gap: '16px', 'min-width': 0 }}>
            <Show when={sec() === 'internet'}>
              <div class="pcard">
                <p class="l0-label">Connection type</p>
                <div class="l0-seg" role="group" aria-label="Connection type" style={{ 'align-self': 'flex-start' }}>
                  <For each={[['dhcp', 'Automatic (DHCP)'], ['static', 'Static'], ['pppoe', 'PPPoE']] as [WanForm['mode'], string][]}>{([m, label]) => (
                    <button class={`l0-seg-item${wan().mode === m ? ' is-active' : ''}`} aria-pressed={wan().mode === m} style={{ border: 0, font: 'inherit', cursor: 'pointer', background: wan().mode === m ? undefined : 'none' }} onClick={() => editWan({ ...wan(), mode: m })}>{label}</button>
                  )}</For>
                </div>
                <Show when={wan().mode === 'dhcp'}><p class="l0-card-sub">The device asks your modem or ISP for an address automatically. Nothing else to fill in.</p></Show>
                <Show when={wan().mode === 'pppoe'}>
                  <div class="l0-grid-2">
                    <label class="l0-card-sub">PPPoE username<input style={field} value={wan().pppoeUser} onInput={(e) => editWan({ ...wan(), pppoeUser: e.currentTarget.value })} placeholder="from your ISP letter" autocomplete="off" /></label>
                    <label class="l0-card-sub">PPPoE password<input style={field} type="password" value={wan().pppoePass} onInput={(e) => editWan({ ...wan(), pppoePass: e.currentTarget.value })} autocomplete="new-password" /></label>
                  </div>
                </Show>
                <Show when={wan().mode === 'static'}>
                  <div class="l0-grid-3">
                    <label class="l0-card-sub">Address / prefix<input style={field} value={wan().ip} onInput={(e) => editWan({ ...wan(), ip: e.currentTarget.value })} placeholder="192.0.2.10/24" /></label>
                    <label class="l0-card-sub">Gateway<input style={field} value={wan().gw} onInput={(e) => editWan({ ...wan(), gw: e.currentTarget.value })} placeholder="192.0.2.1" /></label>
                    <label class="l0-card-sub">DNS (optional)<input style={field} value={wan().dns} onInput={(e) => editWan({ ...wan(), dns: e.currentTarget.value })} placeholder="defaults to gateway" /></label>
                  </div>
                </Show>
              </div>
              <div class="pcard">
                <label class="prow" style={{ border: 0, padding: 0, 'align-items': 'center' }}><span class="l0-label">ISP VLAN</span>
                  <input type="checkbox" checked={wan().vlanOn} onChange={(e) => editWan({ ...wan(), vlanOn: e.currentTarget.checked })} style={{ width: '22px', height: '22px' }} /></label>
                <p class="l0-card-sub">Some fibre ISPs need traffic tagged with a VLAN number. Check your ISP's instructions.</p>
                <Show when={wan().vlanOn}>
                  <div class="l0-grid-3">
                    <label class="l0-card-sub">VLAN ID<input style={field} value={wan().vlan} onInput={(e) => editWan({ ...wan(), vlan: e.currentTarget.value })} placeholder="6" inputmode="numeric" /></label>
                    <label class="l0-card-sub">Outer VLAN (QinQ, optional)<input style={field} value={wan().vlanOuter} onInput={(e) => editWan({ ...wan(), vlanOuter: e.currentTarget.value })} placeholder="none" inputmode="numeric" /></label>
                    <label class="l0-card-sub">Priority (PCP 0–7)<input style={field} value={wan().pcp} onInput={(e) => editWan({ ...wan(), pcp: e.currentTarget.value })} placeholder="0" inputmode="numeric" /></label>
                  </div>
                </Show>
              </div>
              <div class="pcard">
                <label class="prow" style={{ border: 0, padding: 0, 'align-items': 'center' }}><span class="l0-label">Management VLAN (Pro)</span>
                  <input type="checkbox" checked={wan().mgmtOn} onChange={(e) => editWan({ ...wan(), mgmtOn: e.currentTarget.checked })} style={{ width: '22px', height: '22px' }} /></label>
                <p class="l0-card-sub">Reach Mission Control from a separate admin network on the same cable.</p>
                <Show when={wan().mgmtOn}>
                  <div class="l0-grid-3">
                    <label class="l0-card-sub">VLAN ID<input style={field} value={wan().mgmtVlan} onInput={(e) => editWan({ ...wan(), mgmtVlan: e.currentTarget.value })} placeholder="99" inputmode="numeric" /></label>
                    <label class="l0-card-sub">Address / prefix (empty = DHCP)<input style={field} value={wan().mgmtIp} onInput={(e) => editWan({ ...wan(), mgmtIp: e.currentTarget.value })} placeholder="10.0.99.2/24" /></label>
                    <label class="l0-card-sub">Gateway<input style={field} value={wan().mgmtGw} onInput={(e) => editWan({ ...wan(), mgmtGw: e.currentTarget.value })} placeholder="10.0.99.1" /></label>
                  </div>
                </Show>
                <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Management access floor (the admins' network that can always reach this device; empty = none)
                  <input style={field} value={wan().mgmtFloor} onInput={(e) => editWan({ ...wan(), mgmtFloor: e.currentTarget.value })} placeholder="10.0.99.0/24" /></label>
              </div>
            </Show>

            <Show when={sec() === 'wifi'}>
              <WifiDriverStatus calm />
              <WifiCalibration />
              <div class="pcard">
                <p class="l0-label">Network</p>
                <div class="l0-grid-2">
                  <label class="l0-card-sub">Wi-Fi name (1–32 characters)<input style={field} value={wifi().ssid} onInput={(e) => editWifi({ ...wifi(), ssid: e.currentTarget.value })} placeholder="HookProbe-Home" /></label>
                  <label class="l0-card-sub">Password (8–63 characters)<input style={field} type="password" value={wifi().psk} onInput={(e) => editWifi({ ...wifi(), psk: e.currentTarget.value })} autocomplete="new-password" /></label>
                </div>
              </div>
              <div class="pcard">
                <p class="l0-label">Security</p>
                <div class="l0-chips" role="group" aria-label="Security">
                  <For each={[['wpa2', 'WPA2'], ['wpa3', 'WPA3 only'], ['wpa3-transition', 'WPA3 + WPA2']] as [WifiForm['security'], string][]}>{([s, label]) => (
                    <button class={`l0-chip${wifi().security === s ? ' is-on' : ''}`} aria-pressed={wifi().security === s} onClick={() => editWifi({ ...wifi(), security: s })}>{label}</button>
                  )}</For>
                </div>
                <p class="l0-card-sub">{{ wpa2: 'Works with every device. Choose this if older devices can’t connect.', wpa3: 'Strongest. Older devices without WPA3 won’t connect.', 'wpa3-transition': 'WPA3 for devices that support it, WPA2 for the rest.' }[wifi().security]}</p>
              </div>
              <div class="pcard">
                <p class="l0-label">Channel</p>
                <div class="l0-chips" role="group" aria-label="Channel">
                  <For each={['auto', '1', '6', '11', '36', '40', '44', '48']}>{(c) => (
                    <button class={`l0-chip${wifi().channel === c ? ' is-on' : ''}`} aria-pressed={wifi().channel === c} onClick={() => editWifi({ ...wifi(), channel: c })}>{c === 'auto' ? 'Auto' : c}</button>
                  )}</For>
                </div>
                <p class="pcard-note">You can pick 5 GHz channels 36–48. Radar-checked (DFS) channels such as 52 can't be chosen here; Auto uses them only on builds that enable it, and then the Wi-Fi is silent for about a minute while it checks for radar.</p>
              </div>
              <div class="pcard">
                <p class="l0-label">Region</p>
                <div class="l0-grid-2">
                  <label class="l0-card-sub">Country (ISO code, e.g. DE)<input style={field} value={wifi().country ?? ''} maxlength={2} onInput={(e) => editWifi({ ...wifi(), country: e.currentTarget.value.toUpperCase() })} placeholder="device default" /></label>
                  <label class="l0-card-sub">Local time (UTC offset)<input style={field} value={wifi().utcOffset ?? ''} onInput={(e) => editWifi({ ...wifi(), utcOffset: e.currentTarget.value })} placeholder="+02:00" /></label>
                </div>
                <p class="pcard-note">The country sets which Wi-Fi channels and power are legal here; it takes effect after a restart, and only you can change it (a location guess never does). Local time sets when the weekly channel check runs (03:00).</p>
              </div>
              <div class="pcard l0-card--dashed">
                <p class="l0-label">Guest network</p>
                <p class="l0-card-sub">Not available: this device runs one Wi-Fi network (the radio firmware cannot run a second). Put guests in an internet-only zone in My Network instead.</p>
              </div>
            </Show>

            <Show when={sec() === 'firewall'}>
              <p class="pcard-note" style={{ margin: 0 }}>Which devices may talk to each other is easier with zones in <a href="/network/zones">My Network</a>; use these rules for ports, addresses and routes.</p>
              <div class="pcard" aria-label="Log server">
                <p class="l0-label">Log server · syslog</p>
                <p class="l0-card-sub" style={{ margin: 0 }}>The device sends each new detection to one server of yours. It is plain UDP: not encrypted, and a message that gets lost is not sent again.</p>
                <Show when={sample() || !logBlocked()} fallback={<p class="gate-reason" role="note" style={{ margin: 0 }}>{logBlocked()}</p>}>
                  <div style={{ display: 'flex', gap: '8px', 'flex-wrap': 'wrap' }}>
                    <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px', flex: '1 1 180px' }}>Address (IPv4, empty for none)
                      <input style={field} value={logServer().ip} onInput={(e) => setLogServer({ ...logServer(), ip: e.currentTarget.value.trim() })} placeholder="192.0.2.20" /></label>
                    <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px', flex: '0 1 100px' }}>Port
                      <input style={field} inputmode="numeric" value={logServer().port} onInput={(e) => setLogServer({ ...logServer(), port: e.currentTarget.value.trim() })} /></label>
                    <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px', flex: '1 1 180px' }}>Sent through
                      <select style={field} value={logServer().via} onChange={(e) => setLogServer({ ...logServer(), via: e.currentTarget.value as 'wan' | 'mgmt' })}><option value="wan">the internet port</option><option value="mgmt">the management network</option></select></label>
                  </div>
                  <label class="l0-card-sub" style={{ display: 'flex', gap: '8px', 'align-items': 'center', 'min-height': '44px' }}><input type="checkbox" checked={logServer().json} onChange={(e) => setLogServer({ ...logServer(), json: e.currentTarget.checked })} /> Send JSON in place of text</label>
                </Show>
              </div>
              <Show when={logDirty() && !polDirty() && !devPolicy()}><p class="pcard-note" role="note" style={{ margin: 0 }}>Only the log server is sent. The rules below are an example and are not.</p></Show>
              <Show when={!polDirty() && !logDirty() && !devPolicy()}>
                <p class="plan-diff-warn" role="note" style={{ margin: 0 }}>These rules are an <b>example</b> to start from, not your device's current firewall (the device does not report it). Signing them replaces the device's firewall, so change them to what you want first.</p>
              </Show>
              <Show when={devPolicy() && polEditable() && !polDirty()}>
                <p class="pcard-note" role="note" style={{ margin: 0 }}>These are the rules in force on the device. Change them and they replace it; leave them and a bundle sends them again unchanged.</p>
              </Show>
              <Show when={devPolicy() && !polEditable()}>
                <p class="plan-diff-warn" role="note" style={{ margin: 0 }}>The firewall in force uses statements this editor does not handle, so it is shown as text and sent again unchanged; it cannot be edited here. To change it, sign a new policy file offline (os/kernel/tools/policy-sign.py) and upload it in Administration → Signed packs.</p>
                <pre class="pro-pre" aria-label="Firewall in force">{devPolicy()}</pre>
              </Show>
              <Show when={polEditable()}>
              <div class="pcard">
                <p class="l0-label">Access lists · checked top to bottom, first match wins; replies to connections your network opened always come back</p>
                <div class="l0-table-wrap"><table class="l0-table">
                  <thead><tr><th>List</th><th>Seq</th><th>Action</th><th>Proto</th><th>Source</th><th>Destination</th><th>Port</th><th><span class="sr-only">Remove</span></th></tr></thead>
                  <tbody><For each={pol().acls}>{(a, i) => (
                    <tr>
                      <td><input style={cellW('128px')} value={a.name} onInput={(e) => setAcl(i(), { name: e.currentTarget.value })} aria-label="List name" /></td>
                      <td><input style={cellW('64px')} value={a.seq} onInput={(e) => setAcl(i(), { seq: e.currentTarget.value })} aria-label="Sequence" /></td>
                      <td><select style={cellW('96px')} value={a.action} onChange={(e) => setAcl(i(), { action: e.currentTarget.value as AclRow['action'] })} aria-label="Action"><option>allow</option><option>block</option><option>drop</option></select></td>
                      <td><input style={cellW('84px')} value={a.proto} onInput={(e) => setAcl(i(), { proto: e.currentTarget.value })} aria-label="Protocol" /></td>
                      <td><input style={cellW('150px')} value={a.src} onInput={(e) => setAcl(i(), { src: e.currentTarget.value })} aria-label="Source" /></td>
                      <td><input style={cellW('150px')} value={a.dst} onInput={(e) => setAcl(i(), { dst: e.currentTarget.value })} aria-label="Destination" /></td>
                      <td><input style={cellW('84px')} value={a.port} onInput={(e) => setAcl(i(), { port: e.currentTarget.value })} aria-label="Port" /></td>
                      <td><button class="hp-btn" style={{ 'min-height': '36px' }} onClick={() => setPol({ ...pol(), acls: pol().acls.filter((_, j) => j !== i()) })} aria-label="Remove rule"><Icon name="close" size={16} /></button></td>
                    </tr>
                  )}</For></tbody>
                </table></div>
                <div class="l0-card-foot">
                  <button class="hp-btn" onClick={() => {
                    // next free seq in that list (count-based numbering could repeat a seq the device already has)
                    const top = Math.max(0, ...pol().acls.filter((a) => a.name === 'LAN_IN').map((a) => Number(a.seq) || 0));
                    setPol({ ...pol(), acls: [...pol().acls, { name: 'LAN_IN', seq: String(top + 10), action: 'allow', proto: 'any', src: 'any', dst: 'any', port: '' }] });
                  }}>+ Rule</button>
                  <button class="hp-btn" onClick={() => void applyTemplate()}>+ From template: block device-to-device traffic</button>
                </div>
                <Show when={tmplNote()}><p class="plan-diff-warn" role="status" style={{ margin: 0 }}>{tmplNote()}</p></Show>
                <p class="pcard-note">Anything not matched: the list's default (unset = drop). Block rejects so the sender knows; drop is silent.</p>
              </div>
              <div class="pcard">
                <p class="l0-label">Prefix lists · interfaces · routes</p>
                <For each={pol().prefixes}>{(p) => <span class="prow"><span>prefix-list {p.name} seq {p.seq}</span><span>{p.action} {p.prefix}</span></span>}</For>
                <For each={pol().binds}>{(b) => <span class="prow"><span>interface {b.iface}</span><span>{b.kind} {b.dir} {b.name}</span></span>}</For>
                <For each={pol().routes}>{(r) => <span class="prow"><span>route {r.dst}</span><span>via {r.via}{r.gw ? ` gw ${r.gw}` : ''}{r.metric ? ` metric ${r.metric}` : ''}</span></span>}</For>
                <p class="pcard-note">Two default routes with different metrics form an automatic failover pair.</p>
              </div>
              </Show>
            </Show>
          </section>

          <aside class="tl-side" aria-label="Draft file">
            <div class="pcard" style={{ 'border-width': '2px', padding: 0, overflow: 'hidden', gap: 0 }}>
              <span class="prow" style={{ padding: 'var(--hp-space-8) var(--hp-space-16)' }}><span style={{ 'font-weight': 600 }}>{FILE[sec()].name} · draft</span><span>{takesBundles() ? `bundle generation ${bundleGen() - 1} → ${bundleGen()}` : `generation ${activeGen() || '?'} → ${genNum()}`}</span></span>
              <pre style={{ margin: 0, padding: '14px', font: '13px/1.7 var(--hp-font-mono)', background: 'var(--hp-color-surface-sunken)', 'white-space': 'pre-wrap', 'overflow-wrap': 'anywhere' }}>{text().replace(/(pppoe_pass|psk)=.*/g, '$1=••••••••')}</pre>
            </div>
            <Show when={errors().length > 0}>
              <ul style={{ margin: 0, 'padding-left': 'var(--hp-space-16)' }} aria-label="Problems">
                <For each={errors()}>{(e) => <li class={/^Password:/.test(e) && sec() === 'wifi' && !wifi().psk ? 'pcard-note' : 'plan-diff-warn'}>{/^Password:/.test(e) && sec() === 'wifi' && !wifi().psk ? 'Type the Wi-Fi password: the device never shows the current one.' : e}</li>}</For>
              </ul>
            </Show>
            {/* Wireframe AdvInternet / AdvApply: the signed bundle is the default path (live, trial, switches back by itself) */}
            <Show when={takesBundles()} fallback={
              <>
                <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Generation (must be higher than the active one)
                  <input style={field} inputmode="numeric" value={gen()} placeholder={String(activeGen() + 1)} onInput={(e) => setGen(e.currentTarget.value.replace(/\D/g, ''))} /></label>
                <p class="pcard-note">This is the exact file the device will receive (secrets hidden here). You sign it with your key on the next step.</p>
                <Show when={bundleInForce()}>
                  <p class="plan-diff-warn" role="alert" style={{ margin: 0 }}>A configuration bundle is in force (generation {configView()!.generation}), so the device refuses single-file changes. Use "Apply all three together" below, with every section you want to keep.</p>
                </Show>
                <button class="hp-btn hp-btn--primary" disabled={errors().length > 0 || bundleInForce() || exampleOnly()} onClick={startApply}>Review and sign →</button>
                <Show when={exampleOnly()}><p class="pcard-note" style={{ margin: 0 }}>{EXAMPLE_ONLY}</p></Show>
                <a class="hp-btn" href="/network/wan" style={{ 'justify-content': 'center' }}>Discard draft</a>
                <div class="pcard" aria-label="Apply all together">
                  <p class="l0-label">Or apply all three together</p>
                  <p class="l0-card-sub">One signed bundle replaces internet + Wi-Fi + firewall together and runs as a health-checked trial: if the internet does not come back, the device goes back by itself. A single-section change (above) is not health-checked.</p>
                  <button class="hp-btn" onClick={() => { setBStep('review'); setBPhase(0); setBMsg(''); setBOpen(true); }}>Review all three →</button>
                </div>
              </>
            }>
              <p class="pcard-note">Sent with your internet, Wi-Fi and firewall in one signed bundle (secrets hidden here). It applies live, no restart; if the internet does not come back, the device switches back by itself.</p>
              <button class="hp-btn hp-btn--primary" onClick={() => { setBStep('review'); setBPhase(0); setBMsg(''); setBOpen(true); }}>Review and apply live →</button>
              <a class="hp-btn" href="/network/wan" style={{ 'justify-content': 'center' }}>Discard draft</a>
              <Show when={!bundleInForce()} fallback={
                <p class="pcard-note" style={{ margin: 0 }}>A configuration bundle is in force (generation {configView()!.generation}), so single-file changes are refused: every change goes in a bundle.</p>
              }>
                <button class="hp-btn" style={{ 'font-size': '13px' }} disabled={errors().length > 0 || exampleOnly()} onClick={startApply}>Send just this file instead · next restart, no automatic rollback</button>
                <Show when={exampleOnly()}><p class="pcard-note" style={{ margin: 0 }}>{EXAMPLE_ONLY}</p></Show>
              </Show>
            </Show>
          </aside>
        </div>
      </main>

      <Drawer open={open()} title="Review, sign and apply" crumb={`${FILE[sec()].name} · generation ${genNum()}`} onClose={() => setOpen(false)}>
        <ol class="plan-steps" aria-label="Progress">
          <For each={[['review', 'Review'], ['sign', 'Sign'], ['upload', 'Upload and check'], ['done', 'Apply']] as [Step, string][]}>{([s, label], i) => {
            const order: Step[] = ['review', 'sign', 'upload', 'done'];
            const cur = order.indexOf(step() === 'card' ? 'upload' : step());
            return <PlanStep cls={`plan-step${i() < cur || step() === 'done' ? ' plan-step--done' : i() === cur ? ' plan-step--now' : ''}`}>{label}</PlanStep>;
          }}</For>
        </ol>

        <Show when={step() === 'review'}>
          <p class="l0-label">The change</p>
          <div class="plan-diff-lines">
            <For each={current() ? lineDiff(current(), text()) : text().split('\n').filter(Boolean).map((t) => ({ kind: 'added' as const, text: t }))}>{(l) => (
              <div class={`plan-diff-line plan-diff-line--${l.kind}`}><span class="plan-diff-mark">{l.kind === 'added' ? '+' : l.kind === 'removed' ? '−' : ' '}</span>{l.text.replace(/(pppoe_pass|psk)=.*/, '$1=••••••••')}</div>
            )}</For>
          </div>
          <p class="pcard-note">{current() ? `Compared with what the device reports today.${sec() === 'internet' && nowWan()?.unsaid.length ? ` It does not report ${nowWan()!.unsaid.join(', ')}, so look at ${nowWan()!.unsaid.length > 1 ? 'those lines' : 'that line'} yourself.` : ''}` : 'The device does not report this file’s current contents, so the whole new file is shown.'}</p>
          <p class="l0-card-sub"><b>What happens:</b> {sec() === 'firewall' ? 'the new rules take effect after the next reboot.' : 'the connection drops for about a minute during the reboot; Wi-Fi and protection come back on their own.'} If the new settings don't work, the previous generation stays available for rollback.</p>
          <button class="hp-btn hp-btn--primary" onClick={() => setStep('sign')}>Looks right · sign it</button>
        </Show>

        <Show when={step() === 'sign'}>
          <Show when={untrustedFile()}><SigningKeyPanel compact enroll /></Show>
          <Show when={ownerKey()} fallback={<Show when={!untrustedFile()}><SigningKeyPanel compact /></Show>}>
            <p class="l0-card-sub">Signing {FILE[sec()].name} · generation {genNum()} with your key {ownerKey()!.pubHex.slice(0, 8)}…</p>
            <Show when={keyMismatch()}><MismatchNote /></Show>
            <button class="hp-btn hp-btn--primary" disabled={keyMismatch() || untrustedFile()} onClick={() => void sign()}>Sign in this browser</button>
          </Show>
        </Show>

        <Show when={step() === 'upload'}>
          <p class="go-state--up" style={{ margin: 0 }}><Icon name="check" inline /> Signed in the browser</p>
          <p class="l0-card-sub">Upload it: the device checks your signature and that the generation is newer, then stages it for the next boot (device password to send; your signing key authorises it).</p>
          <button class="hp-btn hp-btn--primary" onClick={() => void upload()}>Upload to the device</button>
        </Show>

        <Show when={step() === 'done'}>
          <Show when={staged()} fallback={<p class="go-state--up" style={{ margin: 0, 'font-weight': 600 }}><Icon name="check" inline /> Applied</p>}>
            <p class="go-state--up" style={{ margin: 0, 'font-weight': 600 }}><Icon name="check" inline /> Staged: takes effect at the next restart</p>
            <p class="l0-card-sub">Restart now, or let it apply at the next restart.</p>
            <RestartButton primary />
          </Show>
        </Show>

        <Show when={step() === 'card' && signed()}>
          <p class="go-state--up" style={{ margin: 0 }}><Icon name="check" inline /> Signed in the browser</p>
          <p class="l0-card-sub">{sample() ? 'Preview: no device is connected.' : 'This device cannot take this file over the network yet (ADR 0058).'} Copy both files to the device's boot card (replacing the old ones), then restart it — no build machine needed.</p>
          <div class="l0-card-foot">
            <button class="hp-btn hp-btn--primary" onClick={() => download(FILE[sec()].name, signed()!.txt, 'text/plain')}>Download {FILE[sec()].name}</button>
            <button class="hp-btn" onClick={() => download(FILE[sec()].sig, signed()!.sig)}>Download {FILE[sec()].sig}</button>
          </div>
          <Show when={sec() !== 'firewall'}>
            <p class="pcard-note">{restNote()}</p>
          </Show>
        </Show>
        <Show when={msg()}><p class="pro-sub" role="status" style={{ margin: 0 }}>{msg()}</p></Show>
      </Drawer>

      <Drawer open={bOpen()} title="Apply all three together" crumb={`configuration bundle · generation ${bundleGen()}`} onClose={() => setBOpen(false)}>
        <Show when={takesBundles() && !sample()}>
          <ol class="apply-steps" aria-label="Progress">
            <For each={['Review', 'Sign', 'Send and check', 'Apply live', 'Trial']}>{(label, i) => (
              <li class={i() === bPhase() ? 'is-now' : i() < bPhase() ? 'is-done' : ''} aria-current={i() === bPhase() ? 'step' : undefined}><span>{i() + 1}</span> {label}</li>
            )}</For>
          </ol>
        </Show>
        <p class="l0-card-sub">The bundle is the complete configuration for the sections it carries: a section left out is removed. {takesBundles() ? 'It applies live, without a restart, then runs as a trial' : 'After the restart it runs as a trial'}: the device keeps it once the internet works, or goes back to the previous settings by itself. Changes to the Wi-Fi or the management network must be kept by you within the window.</p>
        <Show when={bStep() === 'review'}>
          <For each={(['wan', 'wifi', 'policy'] as const)}>{(k) => (
            <div class="pcard" style={{ padding: 'var(--hp-space-8) var(--hp-space-12)', gap: 'var(--hp-space-8)' }}>
              <p class="l0-label">{k === 'wan' ? 'Internet' : k === 'wifi' ? 'Wi-Fi' : 'Firewall'}</p>
              <Show when={k === 'policy' || carry(k)} fallback={
                <p class="l0-card-sub" aria-label={`${k} not included`} style={{ margin: 0 }}>Not included: it keeps its settings from the device's own files (the bundle in force has none for it). Change it in its tab to include it.</p>
              }>
              <Show when={k !== 'policy' || polDirty() || logDirty() || !!devPolicy()} fallback={
                <p class="l0-card-sub" aria-label="Firewall not included" style={{ margin: 0 }}>Not included: the device keeps the firewall from its own files (no bundle is in force). To replace it, edit the Firewall tab first.</p>
              }>
                <Show when={sectionDiff(k)} fallback={<>
                  <p class="pcard-note" style={{ margin: 0 }}>{k === 'policy' ? (polDirty() ? 'Replaced by your edits in the Firewall tab.' : logDirty() ? 'Only the log server. The firewall stays as it is.' : 'Kept: sent again exactly as in force.') : 'Replaces the device\u2019s current setting (the device does not report it, so no comparison).'}</p>
                  <pre style={{ margin: 0, font: '12px/1.6 var(--hp-font-mono)', 'white-space': 'pre-wrap' }}>{(() => { try { return mask(bundleSections()[k] ?? ''); } catch (e) { return String((e as Error).message); } })()}</pre>
                </>}>{(d) => (
                  <Show when={d().removed.length || d().added.length} fallback={<p class="pcard-note" aria-label={`${k} unchanged`} style={{ margin: 0 }}>Unchanged: sent again exactly as in force{k !== 'policy' ? ' (the password, which the device never shows, is sent again as typed)' : ''}.</p>}>
                    <div class="plan-diff-lines" aria-label={`${k} changes`}>
                      <For each={d().removed}>{(l) => <div class="plan-diff-line plan-diff-line--removed"><span class="plan-diff-mark">−</span>{l}</div>}</For>
                      <For each={d().added}>{(l) => <div class="plan-diff-line plan-diff-line--added"><span class="plan-diff-mark">+</span>{l}</div>}</For>
                    </div>
                    <p class="pcard-note" style={{ margin: 0 }}>{d().same} line{d().same === 1 ? '' : 's'} unchanged.</p>
                  </Show>
                )}</Show>
              </Show>
              </Show>
            </div>
          )}</For>
          <Show when={carry('wan') || carry('wifi')}><p class="l0-card-sub" style={{ margin: 0 }}>A bundle carries every section it includes, even the ones you did not change, and the device never shows passwords back: type them again, even if they stay the same.</p></Show>
          <Show when={carry('wan') && wan().mode === 'pppoe'}>
            <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>PPPoE password (again)
              <input style={field} type="password" autocomplete="off" value={wan().pppoePass === '(current)' ? '' : wan().pppoePass} onInput={(e) => editWan({ ...wan(), pppoePass: e.currentTarget.value })} /></label>
          </Show>
          <Show when={carry('wifi')}>
          <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Wi-Fi password (again)
            <input style={field} type="password" autocomplete="new-password" value={wifi().psk} onInput={(e) => editWifi({ ...wifi(), psk: e.currentTarget.value })} /></label>
          </Show>
          <Show when={bundleProblems().length > 0}>
            <ul style={{ margin: 0, 'padding-left': 'var(--hp-space-16)' }} aria-label="Bundle problems"><For each={bundleProblems()}>{(e) => <li class="plan-diff-warn">{e}</li>}</For></ul>
          </Show>
          <p class="pcard-note" aria-label="Device binding">{deviceIdHex() ? `Bound to this device (id ${deviceIdHex().slice(0, 8)}…): any other device refuses it.` : 'Not bound to a device: this device does not report an identity, so the bundle would be accepted by any device that trusts your key.'}</p>
          <p class="pcard-note" aria-label="At rest">{restNote()}</p>
          <Show when={untrusted()}><SigningKeyPanel compact enroll /></Show>
          <Show when={ownerKey()} fallback={<Show when={!untrusted()}><SigningKeyPanel compact /></Show>}>
            <Show when={keyMismatch()}><MismatchNote /></Show>
            <button class="hp-btn hp-btn--primary" disabled={bundleProblems().length > 0 || keyMismatch() || untrusted()} onClick={() => void applyBundle()}>{takesBundles() ? 'Sign and upload the bundle' : 'Sign the bundle'}</button>
          </Show>
        </Show>
        <Show when={bStep() === 'done'}>
          <Show when={bLive()} fallback={<>
            <p class="go-state--up" style={{ margin: 0, 'font-weight': 600 }}><Icon name="check" inline /> Staged as a trial for the next restart</p>
            <p class="l0-card-sub">After the restart a banner shows the trial with a countdown: keep it, or let it go back by itself.</p>
            <RestartButton primary />
          </>}>
            <p class="go-state--up" style={{ margin: 0, 'font-weight': 600 }}><Icon name="check" inline /> Applied live: on trial now</p>
            <p class="l0-card-sub">No restart needed. The banner at the top shows the countdown{bNeedsConfirm() ? ': press Keep it within the window, or the device switches back by itself.' : ': the device keeps it once the internet works, or switches back by itself.'}</p>
          </Show>
        </Show>
        <Show when={bStep() === 'files' && bFiles()}>
          <p class="go-state--up" style={{ margin: 0 }}><Icon name="check" inline /> Signed in the browser</p>
          <p class="l0-card-sub">{sample() ? 'Preview: no device is connected.' : 'This device does not take configuration bundles yet.'} The signed bundle can be checked with <code>hqcfg.py verify</code>.</p>
          <div class="l0-card-foot">
            <button class="hp-btn" onClick={() => download('HQCFG1.BIN', bFiles()!.bin)}>Download HQCFG1.BIN</button>
            <button class="hp-btn" onClick={() => download('HQCFG1.SIG', bFiles()!.sig)}>Download HQCFG1.SIG</button>
          </div>
        </Show>
        <Show when={bMsg()}><p class="pro-sub" role="status" style={{ margin: 0 }}>{bMsg()}</p></Show>
      </Drawer>
    </AppShell>
  );
};

export default AdvancedConfigApp;
