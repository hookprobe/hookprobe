/**
 * NetworkLive — My Network (Layer 0 pillar; wireframe "My Network"): every device, grouped into the
 * zones the operator-signed DEVICES.TXT gives them (parity G9 / G13). Three views, each a real route:
 * Zones (/network/zones), Map (/network/map), List (/network/devices). Selecting a device opens the
 * shared Drawer.
 *
 * Durable changes (zone, name) are made by re-signing DEVICES.TXT (ADR 0053 S7), so those controls
 * are greyed with that reason. The one session action is a time-bounded "Isolate 1 h" (ADR 0053
 * `isolate`: owner key, expires by itself, DHCP/DNS keep working). With no device answering, the
 * sample devices below render under the Sample-data banner.
 */
import { type Component, For, Show, createEffect, createMemo, createSignal, on, onMount } from 'solid-js';

import { devices, refetch as refetchDevices } from '../store/obsLive';
import { formatTime, type DeviceRow } from '../store/api';
import { promptAndRun } from '../store/actions';
import { tlsFor as tlsOf, tlsClients, sniNames, type TlsClient } from '../store/tlsLive';
import { substrate } from '../store/mock';
import { healthChecked } from '../store/health';
import AppShell, { normPath } from './AppShell';
import PageHeader from './PageHeader';
import Drawer from './Drawer';
import OwnerChangePlan from './OwnerChangePlan';
import NewDevicesCard from './NewDevicesCard';
import ForgetDevice from './ForgetDevice';
import Answer from './Answer';
import { ownerRules, refreshOwnerRules, checkLabel } from '../store/ownerRules';
import { named, NAME_BASIS } from '../store/deviceNames';
import { traceHref } from '../store/routes';
import { csvFile } from '../store/csv';
import { download } from '../store/signing';
import { isUnsynced } from '../store/story';

const ZONES: { key: string; label: string; blurb: string }[] = [
  { key: 'full', label: 'Full access', blurb: 'Internet and the local network.' },
  { key: 'internet_only', label: 'Internet only', blurb: 'No access to other local devices or Mission Control.' },
  { key: 'lan_only', label: 'Local only', blurb: 'No internet.' },
  { key: 'quarantine', label: 'Quarantine', blurb: 'DHCP and DNS only.' },
];


const now = Math.floor(Date.now() / 1000);
const S = (id: string, label: string, ip: string, policy: string, category: string, active = true): DeviceRow =>
  ({ id, ip, mac: `02:00:00:00:00:${id.padStart(2, '0')}`, first_seen: now - 86400 * 3, last_seen: now - 60, label, policy, category, active });
const SAMPLE: DeviceRow[] = [
  S('1', 'Alina MacBook', '10.66.0.21', 'full', 'Laptop'),
  S('2', 'Alina iPhone', '10.66.0.22', 'full', 'Phone'),
  S('3', 'Living room Apple TV', '10.66.0.23', 'full', 'TV'),
  S('4', "Ana's iPad", '10.66.0.31', 'internet_only', 'Tablet'),
  S('5', "Luca's Fire tablet", '10.66.0.32', 'internet_only', 'Tablet', false),
  S('6', 'Thermostat', '10.66.0.41', 'internet_only', 'Sensor'),
  S('7', 'Network printer', '10.66.0.51', 'lan_only', 'Printer'),
  S('8', 'Kitchen camera', '10.66.0.42', 'quarantine', 'Camera'),
];
/** Sample: one name is on the block list, and the address came from somewhere else (rule 126). */
const T = (client: string, ja4: string, sni: string, shield_bypass = false): TlsClient => ({ client, ja4, sni, count: 1, last_ms: 0, ioc: false, shield_bypass });
const SAMPLE_TLS: TlsClient[] = [T('10.66.0.23', 't13d1516h2_8daaf6152771_02713d6af862', 'video.example'), T('10.66.0.23', 't13d1516h2_8daaf6152771_02713d6af862', 'ads.example', true)];
/** Why the device is in its zone, by `policy_basis`; a missing or unknown value gets no sentence. */
const BASIS = new Map<string, string>([
  ['default', 'No rule applies to this device, so it has full access.'],
  ['signed', 'A line in your signed DEVICES.TXT puts it in this zone.'],
  ['owner_rule', 'A rule you made in Mission Control puts it in this zone.'],
  ['new_device', 'It is restricted because it is new and you have not approved it yet.'],
]);

function zoneOf(d: DeviceRow): string {
  return d.policy && ZONES.some((z) => z.key === d.policy) ? d.policy : 'full';
}
const nameOf = (d: DeviceRow) => named(d)?.name ?? d.ip;
const kindOf = (d: DeviceRow) => [d.mdns_model || d.model, d.vendor, d.category].filter(Boolean).join(' · ') || 'Device';

const zoneLabel = (d: DeviceRow) => ZONES.find((z) => z.key === zoneOf(d))?.label ?? '';
const statusOf = (d: DeviceRow) => (d.active === false ? 'Lease expired' : 'Online');
const addressNumber = (ip: string) => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);
const byText = (a: string, b: string) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });

type SortKey = 'device' | 'zone' | 'address' | 'seen' | 'status';
const COLUMNS: { key: SortKey; label: string; compare: (a: DeviceRow, b: DeviceRow) => number }[] = [
  { key: 'device', label: 'Device', compare: (a, b) => byText(nameOf(a), nameOf(b)) },
  { key: 'zone', label: 'Zone', compare: (a, b) => byText(zoneLabel(a), zoneLabel(b)) },
  { key: 'address', label: 'Address', compare: (a, b) => addressNumber(a.ip) - addressNumber(b.ip) },
  { key: 'seen', label: 'Last seen', compare: (a, b) => a.last_seen - b.last_seen },
  { key: 'status', label: 'Status', compare: (a, b) => byText(statusOf(a), statusOf(b)) },
];
const matches = (d: DeviceRow, text: string) =>
  [nameOf(d), d.ip, d.mac, d.vendor, d.category, d.mdns_model, d.model].some((v) => v?.toLowerCase().includes(text));

/** The list as a file. What the device did not report stays an empty cell, so no fallback of the screen is used here. The mark
 *  in front says UTF-8: without it Excel garbles a name such as "Frigider Ștefan". */
function saveList(list: DeviceRow[]): void {
  const utc = (ts: number) => (isUnsynced(ts) ? '' : new Date(ts * 1000).toISOString());
  const head = ['name', 'what the name rests on', 'address', 'hardware address', 'maker', 'kind', 'zone', 'first seen (UTC)', 'last seen (UTC)', 'status'];
  const rows = list.map((d) => {
    const n = named(d);
    return [
      n?.name ?? '', n ? NAME_BASIS[n.basis] : '', d.ip, d.mac ?? '', d.vendor ?? '', d.category ?? '',
      ZONES.find((z) => z.key === d.policy)?.label ?? '', utc(d.first_seen), utc(d.last_seen),
      d.active === undefined ? '' : statusOf(d),
    ];
  });
  download(`hookprobe-devices-${new Date().toISOString().slice(0, 10)}.csv`, csvFile(head, rows), 'text/csv');
}

type View = 'zones' | 'map' | 'list';
function viewFor(path: string): View {
  return path.startsWith('/network/devices') ? 'list' : path.startsWith('/network/map') ? 'map' : 'zones';
}

/** A time of day for today, a date and time otherwise ("First seen 17:26" three days ago read as later than "Last seen 17:25"). */
function when(ts: number): string {
  const d = new Date(ts * 1000);
  return d.toDateString() === new Date().toDateString() ? formatTime(ts) : d.toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
}

const NetworkLive: Component<{ path?: string }> = (props) => {
  const [path, setPath] = createSignal(props.path ?? '/network/zones');
  const [msg, setMsg] = createSignal('');
  const [sel, setSel] = createSignal<string | null>(null);
  createEffect(on(sel, () => setMsg(''), { defer: true })); // the answer is about the device that was open
  const [moveTo, setMoveTo] = createSignal<string | null>(null);
  const [renaming, setRenaming] = createSignal(false);
  const [newName, setNewName] = createSignal('');
  const [nameReq, setNameReq] = createSignal<{ op: 'set' | 'remove'; value: string } | null>(null);
  onMount(() => { setPath(normPath(location.pathname)); void refetchDevices(); void refreshOwnerRules(); });
  const ownerLabel = (mac?: string | null) => (mac ? ownerRules()?.rules.find((r) => r.kind === 'device_label' && r.target.toLowerCase() === mac.toLowerCase()) : undefined);
  const closeRename = () => { setRenaming(false); setNewName(''); setNameReq(null); };

  const sample = () => healthChecked() && !substrate();
  const rows = (): DeviceRow[] => (sample() ? SAMPLE : devices());
  const tlsFor = (ip: string) => tlsOf(ip, sample() ? SAMPLE_TLS : tlsClients());
  const view = () => viewFor(path());
  const [find, setFind] = createSignal('');
  /** null until a heading is pressed: the device's own order. */
  const [sort, setSort] = createSignal<{ key: SortKey; dir: 'ascending' | 'descending' } | null>(null);
  const sortBy = (key: SortKey) => setSort((s) => ({ key, dir: s?.key === key && s.dir === 'ascending' ? 'descending' : 'ascending' }));
  const listed = createMemo(() => {
    const text = find().trim().toLowerCase();
    const kept = text ? rows().filter((d) => matches(d, text)) : rows();
    const s = sort();
    const column = s && COLUMNS.find((c) => c.key === s.key);
    if (!column) return kept;
    const sign = s.dir === 'ascending' ? 1 : -1;
    return [...kept].sort((a, b) => sign * column.compare(a, b));
  });
  const grouped = createMemo(() => {
    const m = new Map<string, DeviceRow[]>();
    for (const d of rows()) m.set(zoneOf(d), [...(m.get(zoneOf(d)) ?? []), d]);
    return m;
  });
  const active = createMemo(() => rows().filter((d) => d.active !== false).length);
  const selected = () => rows().find((d) => d.id === sel()) ?? null;
  /** Other entries with the same high-confidence identity: one device seen under rotating private MACs. */
  const twins = (d: DeviceRow): string => {
    if (!d.identity || d.identity_basis !== 'high') return '';
    return rows().filter((o) => o !== d && o.identity === d.identity).map((o) => o.ip).join(', ');
  };
  /** The device's TLS-fingerprint guess, left out when the rotated-address line already names that device. */
  const likely = (d: DeviceRow) => {
    const hint = d.likely_same_as;
    if (!hint) return null;
    const earlier = rows().find((o) => o !== d && o.mac?.toLowerCase() === hint.mac.toLowerCase());
    if (earlier && twins(d) && earlier.identity === d.identity) return null;
    return { ...hint, name: earlier ? nameOf(earlier) : hint.mac };
  };

  const DevButton: Component<{ d: DeviceRow }> = (p) => (
    <button class={`dev-btn${sel() === p.d.id ? ' is-selected' : ''}`} onClick={() => setSel(p.d.id)}>
      <span class={`dev-dot${p.d.active === false ? ' dev-dot--off' : ''}`} aria-hidden="true" />
      <span class="dev-name">{nameOf(p.d)}</span>
      <Show when={tlsFor(p.d.ip).ioc.length > 0 || tlsFor(p.d.ip).bypass.length > 0}><span class="dev-flag">check</span></Show>
      <Show when={p.d.active === false}><span class="sr-only">(offline)</span></Show>
    </button>
  );

  return (
    <AppShell path={props.path ?? '/network/zones'}>
      <main class="l0-main l0-main--wide" aria-label="My Network">
        <PageHeader
          title="My Network"
          status={<>{rows().length} device{rows().length === 1 ? '' : 's'} known to this device · {active()} with a live lease · grouped by zone</>}
          segmentsLabel="View"
          segments={[
            { label: 'Zones', href: '/network/zones', active: view() === 'zones' },
            { label: 'Map', href: '/network/map', active: view() === 'map' },
            { label: 'List', href: '/network/devices', active: view() === 'list' },
          ]}
        />
        <Show when={!sample()}><NewDevicesCard rows={rows()} nameOf={nameOf} onOpen={setSel} onChanged={() => void refetchDevices()} /></Show>
        <p class="l0-card-sub" style={{ margin: 0 }}>Select a device to see it, isolate it for an hour, or check why it is flagged.</p>

        <Show when={rows().length > 0} fallback={<p class="l0-muted">No devices have joined yet.</p>}>
          <Show when={view() !== 'list'} fallback={
            <>
              <div>
                <label class="l0-label" for="device-find">Find a device</label>
                <div class="shield-add-row">
                  <input id="device-find" class="shield-add-input" type="search" value={find()} autocomplete="off" spellcheck={false}
                    onInput={(e) => setFind(e.currentTarget.value)} />
                </div>
              </div>
              <div class="l0-table-wrap">
                <table class="l0-table">
                  <thead><tr>
                    <For each={COLUMNS}>{(c) => (
                      <th scope="col" aria-sort={sort()?.key === c.key ? sort()!.dir : undefined}>
                        <button class="hp-btn" onClick={() => sortBy(c.key)}
                          style={{ display: 'inline-flex', 'align-items': 'center', 'justify-content': 'flex-start', gap: 'var(--hp-space-8)', 'min-width': '44px', border: 0, padding: 0, background: 'none', color: 'inherit', font: 'inherit', 'letter-spacing': 'inherit', 'text-transform': 'inherit' }}>
                          {c.label}
                          <Show when={sort()?.key === c.key}>
                            <svg aria-hidden="true" width="13" height="13" viewBox="0 0 24 24" fill="none"
                              stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                              <path d={sort()!.dir === 'ascending' ? 'm6 15 6-6 6 6' : 'm6 9 6 6 6-6'} />
                            </svg>
                          </Show>
                        </button>
                      </th>
                    )}</For>
                  </tr></thead>
                  <tbody>
                    <For each={listed()} fallback={<tr><td colSpan={COLUMNS.length}><span role="status">No device matches.</span></td></tr>}>{(d) => (
                      <tr>
                        <td><button class="dev-btn" style={{ border: 0, padding: 0, background: 'none', 'min-height': '32px' }} onClick={() => setSel(d.id)}>{nameOf(d)}</button></td>
                        <td>{zoneLabel(d)}</td>
                        <td class="l0-num" style={{ 'font-weight': 400 }}>{d.ip}</td>
                        <td>{when(d.last_seen)}</td>
                        <td>{statusOf(d)}</td>
                      </tr>
                    )}</For>
                  </tbody>
                </table>
              </div>
              <Show when={!sample() && listed().length > 0}>
                <div>
                  <button class="hp-btn" onClick={() => saveList(listed())}>Save {listed().length} device{listed().length === 1 ? '' : 's'} as CSV</button>
                  <p class="l0-card-sub">The file stays on this computer and holds hardware addresses.</p>
                </div>
              </Show>
            </>
          }>
            <div class="zones">
              <For each={ZONES.filter((z) => view() === 'zones' || (grouped().get(z.key) ?? []).length > 0)}>{(z) => (
                <section class={`l0-card zone${(grouped().get(z.key) ?? []).length === 0 ? ' l0-card--dashed' : ''}`} aria-label={z.label}>
                  <div class="zone-head"><h2 class="zone-name">{z.label}</h2><span class="zone-count">{(grouped().get(z.key) ?? []).length}</span></div>
                  <p class="zone-rule">{z.blurb}</p>
                  <For each={grouped().get(z.key) ?? []} fallback={<p class="l0-card-sub">No devices in this zone.</p>}>{(d) => <DevButton d={d} />}</For>
                </section>
              )}</For>
            </div>
          </Show>
        </Show>
        <p class="l0-card-sub">
          Names and zones you set here are permanent owner rules (device password); your signed DEVICES.TXT stays the baseline. "Isolate 1 h" is temporary and expires by itself.
          {' '}Rules beyond zones (ports, addresses, routes) are in <a href="/protect/policies">Firewall and routes</a>.
          {' '}<a href={traceHref()}>Follow traffic through this gateway</a>, step by step.
        </p>
      </main>

      <Drawer open={!!selected()} title={selected() ? nameOf(selected()!) : ''} onClose={() => { setSel(null); setMoveTo(null); closeRename(); }}
        crumb={selected() ? `${kindOf(selected()!)} · ${selected()!.active === false ? 'lease expired' : 'online'}` : ''}
        footer={
          <Show when={selected()}>
            <Show when={!sample() && selected()!.mac && zoneOf(selected()!) !== 'quarantine'} fallback={
              <Show when={sample()}>
                <span class="gate gate--off"><span class="gate-body" ref={(el) => el.setAttribute('inert', '')} aria-hidden="true"><button class="hp-btn hp-btn--primary">Isolate 1 h</button></span>
                  <span class="gate-reason" role="note">Preview: on a device this isolates it for an hour.</span></span>
              </Show>
            }>
              <button class="hp-btn hp-btn--primary" title="Quarantine for 1 hour (device password; DHCP and DNS keep working; expires on its own)"
                onClick={async () => setMsg(await promptAndRun('isolate', selected()!.mac!, 3600))}>Isolate 1 h</button>
            </Show>
            <button class="hp-btn" aria-expanded={renaming()} disabled={!sample() && !selected()!.mac}
              title={selected()!.mac || sample() ? 'Give this device a name (a permanent owner rule; device password)' : 'No hardware address is on record, so a name cannot be attached'}
              onClick={() => { if (renaming()) closeRename(); else { setRenaming(true); setNewName(nameOf(selected()!)); } }}>Rename</button>
          </Show>
        }>
        <Show when={selected()}>{(d) => {
          const t = () => tlsFor(d().ip);
          return (
            <>
              {/* here, not on the page: the page is behind this panel */}
              <Answer text={msg()} class="l0-card-sub" />
              <div class="dev-facts">
                <p class="l0-card-sub">Zone<b>{ZONES.find((z) => z.key === zoneOf(d()))?.label}</b>
                  <Show when={BASIS.get(d().policy_basis ?? '')}>{(why) => <span>{why()}</span>}</Show>
                </p>
                <p class="l0-card-sub">Identified as<b>{kindOf(d())}{d().confidence ? ` (${d().confidence}% via ${d().id_source})` : ''}</b></p>
                <p class="l0-card-sub">Address<b>{d().ip}</b></p>
                <p class="l0-card-sub">Hardware address<b>{d().mac ?? '—'}{d().private_mac ? ' (private)' : ''}</b></p>
                <p class="l0-card-sub">First seen<b>{when(d().first_seen)}</b></p>
                <p class="l0-card-sub">Last seen<b>{when(d().last_seen)}</b></p>
              </div>
              <Show when={renaming()}>
                <div aria-label="Rename">
                  <p class="l0-label">Name</p>
                  <input class="dev-name-input" value={newName()} maxLength={31} autocomplete="off" aria-label="New name"
                    onInput={(e) => { setNewName(e.currentTarget.value); setNameReq(null); }} />
                  <Show when={checkLabel(newName())}><p class="plan-diff-warn" style={{ margin: 0 }}>{checkLabel(newName())}</p></Show>
                  <div class="l0-card-foot">
                    <button class="hp-btn hp-btn--primary" disabled={!newName() || !!checkLabel(newName()) || newName() === nameOf(d())}
                      onClick={() => setNameReq({ op: 'set', value: newName() })}>Preview</button>
                    <Show when={ownerLabel(d().mac)}>
                      <button class="hp-btn" onClick={() => setNameReq({ op: 'remove', value: '' })}>Use the signed name</button>
                    </Show>
                  </div>
                  <Show when={sample()}><p class="gate-reason">Preview: on a device the name becomes a permanent owner rule (device password).</p></Show>
                  <Show when={!sample() && nameReq() && d().mac}>
                    <Show keyed when={`${d().mac}|${nameReq()!.op}|${nameReq()!.value}`}>
                      <OwnerChangePlan title={`Rename ${nameOf(d())}`}
                        change={nameReq()!.op === 'set' ? { op: 'set', kind: 'device_label', target: d().mac!, value: nameReq()!.value } : { op: 'remove', kind: 'device_label', target: d().mac! }}
                        onVerified={() => void refetchDevices()} onDone={closeRename} />
                    </Show>
                  </Show>
                </div>
              </Show>
              <div>
                <p class="l0-label">Move to zone</p>
                <div class="l0-chips" role="group" aria-label="Move to zone">
                  <For each={ZONES.filter((z) => z.key !== zoneOf(d()))}>{(z) => (
                    <button class={`l0-chip${moveTo() === z.key ? ' is-on' : ''}`} aria-pressed={moveTo() === z.key}
                      disabled={sample() || !d().mac} onClick={() => setMoveTo(z.key)}>{z.label}</button>
                  )}</For>
                </div>
                <Show when={sample()}><p class="gate-reason">Preview: on a device this becomes a permanent owner rule (device password).</p></Show>
                <Show when={!sample() && !d().mac}><p class="gate-reason">No hardware address is on record for this device, so a zone rule cannot be attached to it.</p></Show>
                <Show when={!sample() && moveTo() && d().mac}>
                  <Show keyed when={`${d().mac}|${moveTo()}`}>
                    <OwnerChangePlan title={`Move ${nameOf(d())}`}
                      change={{ op: 'set', kind: 'device_policy', target: d().mac!, value: moveTo()! }}
                      onVerified={() => void refetchDevices()} onDone={() => setMoveTo(null)} />
                  </Show>
                </Show>
              </div>
              <Show when={d().os}><p class="l0-card-sub">System: {d().os}</p></Show>
              <Show when={d().ssdp_server}><p class="l0-card-sub">Announces: {d().ssdp_server}</p></Show>
              <Show when={twins(d())}><p class="l0-card-sub">Same device as {twins(d())} (its private address rotated).</p></Show>
              <Show when={likely(d())}>{(l) => <p class="l0-card-sub">Probably the same device as {l().name}: {l().common} TLS fingerprints in common, {l().jaccard}% overlap.</p>}</Show>
              <Show when={t().fingerprints > 0}>
                <div>
                  <p class="l0-label">Encrypted connections</p>
                  <p class="net-tls">{t().fingerprints} client program{t().fingerprints > 1 ? 's' : ''}{t().names.length ? ` to ${t().names.slice(0, 4).join(', ')}${t().names.length > 4 ? ` +${t().names.length - 4}` : ''}` : ''}</p>
                  <Show when={t().ioc.length > 0}>
                    <p class="net-flag" style={{ margin: 0 }}>Known-bad TLS client: JA4 {t().ioc.map((x) => x.ja4).join(', ')} is on your signed threat-intel list (rule 125).</p>
                  </Show>
                  <Show when={t().bypass.length > 0}>
                    <p class="net-flag" style={{ margin: 0 }}>Went around Shield: tried to reach {sniNames(t().bypass).join(', ')}, a name Shield blocks (rule 126).</p>
                  </Show>
                </div>
              </Show>
              <Show when={!sample() && d().mac}><ForgetDevice mac={d().mac!} name={nameOf(d())} /></Show>
              <a class="l0-link-row" href={traceHref({ device: d().ip })}>Follow this device's traffic →</a>
              <a class="l0-link-row" href="/investigate/queue">See incidents for {d().ip} →</a>
            </>
          );
        }}</Show>
      </Drawer>
    </AppShell>
  );
};

export default NetworkLive;
