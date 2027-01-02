/**
 * ShieldApp — Shield (Pillar 1: DNS / ad-blocker) Solid island.
 *
 * Route: /network/dns  (Astro static page, Solid client:only island (browser-rendered; no prerendered markup, ~60 KB gz less in the device image))
 *
 * Spec references:
 *   - docs/research/v2-customer-experience.md §0 (Pillar 1 — Shield) + §progressive disclosure
 *   - docs/architecture/MissionControl.md §6b (Network / Gateway workspace)
 *   - V1: shared/dnsXai/engine.py (DomainCategory, WhitelistSource, ML ensemble),
 *         live as guardian-dnsxai DoH :5353
 *
 * Customer want #1: "DNS / ad-blocker they understand and control."
 *   - Plain-language verdict first; the big number is blocked-today.
 *   - 3-level protection dial (Relaxed / Balanced / Strict) = progressive disclosure.
 *   - Per-category breakdown (what's being blocked, threats in red).
 *   - Allow & Block lists they fully control — add/remove with a plan-as-diff.
 *
 * Every change opens the plan-as-diff strip before applying (app-wide mandate).
 * Layout follows the wireframe board "Shield": KPI cards, then labelled cards with plain rows.
 */

import {
  type Component, type Accessor,
  createSignal, createMemo, For, Show, batch, onMount,
} from 'solid-js';
import { dnsLive, startDnsLive, VERDICT_LABEL, QTYPE, type DnsLive, dnsState, dnsFailures } from '../store/dnsLive';
import { actionsView, protectiveActions, refreshActions, promptAndRun, revokeAction, type ActiveAction } from '../store/actions';
import { setCopilotOpen, substrate } from '../store/mock';
import { devices, refetch as refetchDevices } from '../store/obsLive';
import { holderAt, named, targetText } from '../store/deviceNames';
import AppShell from './AppShell';
import { dnsAudit, blockSource, domainText, staysBlocked, type DnsLiveX } from '../store/explain';
import PageHeader from './PageHeader';
import Answer from './Answer';
import {
  type BlockCategory, type ProtectionLevel, type ListEntry, type ShieldChange,
  CATEGORY_LABELS, SOURCE_LABELS, LEVEL_INFO,
  INITIAL_CATEGORIES, INITIAL_ALLOW, INITIAL_BLOCK, SHIELD_TOTALS,
  buildShieldChange,
} from '../store/dnsMock';

// ── Helpers ─────────────────────────────────────────────────────────────────

const LEVELS: ProtectionLevel[] = ['relaxed', 'balanced', 'strict'];
const SAMPLE_TOP: [string, number, string][] = [['ads.example-tracker.net', 1204, 'Smart TV'], ['metrics.example-cdn.com', 866, 'Phones'], ['telemetry.example-iot.io', 412, 'Thermostat'], ['bad-site.example', 12, 'malware']];

function sourceClass(s: ListEntry['source']): string {
  return s === 'system' ? 'src--system' : s === 'ml-learned' ? 'src--ml' : 'src--user';
}

// ── Card with a label (wireframe "Shield") ────────────────────────────────────

const Panel: Component<{ title: string; children: any }> = (props) => (
  <section class="pcard shield-panel" aria-label={props.title}>
    <p class="l0-label">{props.title}</p>
    {props.children}
  </section>
);

// ── Plan-as-diff strip (reuses the global .net-plan-strip styles) ─────────────

const PlanStrip: Component<{ change: ShieldChange; onApply: () => void; onCancel: () => void }> = (props) => {
  const [expanded, setExpanded] = createSignal(false);
  return (
    <div class="net-plan-strip" role="region" aria-label="Pending change — review before applying">
      <div class="plan-strip-inner">
        <div class="plan-strip-body">
          <div class="plan-strip-label">Pending change</div>
          <div class="plan-strip-summary">{props.change.summary}</div>
          <button class="plan-tech-toggle" onClick={() => setExpanded(v => !v)} aria-expanded={expanded()}>
            Technical details
            <svg aria-hidden="true" width="12" height="12" viewBox="0 0 24 24" fill="none"
              stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"
              style={{ transform: expanded() ? 'rotate(180deg)' : 'none', transition: 'transform var(--hp-motion-duration-fast)' }}>
              <path d="M6 9l6 6 6-6" />
            </svg>
          </button>
          <Show when={expanded()}>
            <div class="plan-tech-body" role="note">{props.change.technical}</div>
          </Show>
        </div>
        <div class="plan-strip-actions">
          <button class="plan-cancel-btn" onClick={props.onCancel}>Cancel</button>
          <button class="plan-apply-btn" onClick={props.onApply}>
            Apply
            <svg aria-hidden="true" width="13" height="13" viewBox="0 0 24 24" fill="none"
              stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M20 6 9 17l-5-5" />
            </svg>
          </button>
        </div>
      </div>
    </div>
  );
};

// ── List panel (Allow / Block) ────────────────────────────────────────────────

interface ListPanelProps {
  entries:   Accessor<ListEntry[]>;
  emptyHint: string;
  onAdd:     (domain: string) => void;
  onRemove:  (domain: string) => void;
  disabled:  Accessor<boolean>;
  inputLabel: string;
}

const ListBlock: Component<ListPanelProps> = (props) => {
  const [draft, setDraft] = createSignal('');
  const submit = () => {
    const d = draft().trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    if (d) { props.onAdd(d); setDraft(''); }
  };
  return (
    <>
      <Show when={props.entries().length > 0} fallback={<div class="shield-empty">{props.emptyHint}</div>}>
        <ul class="shield-list">
          <For each={props.entries()}>
            {(e) => (
              <li class="shield-list-row">
                <span class="shield-domain">{e.domain}</span>
                <span class={`shield-src ${sourceClass(e.source)}`} title={`Source: ${SOURCE_LABELS[e.source]}`}>
                  {SOURCE_LABELS[e.source]}
                </span>
                <Show when={e.source !== 'system'}>
                  <button
                    class="shield-remove"
                    onClick={() => props.onRemove(e.domain)}
                    disabled={props.disabled()}
                    aria-label={`Remove ${e.domain}`}
                  >×</button>
                </Show>
              </li>
            )}
          </For>
        </ul>
      </Show>
      <div class="shield-add-row">
        <input
          class="shield-add-input"
          type="text"
          placeholder="example.com"
          value={draft()}
          onInput={(e) => setDraft(e.currentTarget.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') submit(); }}
          disabled={props.disabled()}
          aria-label={props.inputLabel}
          autocomplete="off"
          spellcheck={false}
        />
        <button class="hp-btn" onClick={submit} disabled={props.disabled() || !draft().trim()}>Add</button>
      </div>
    </>
  );
};

// ── Live view (heqk device, ADR 0052) ──────────────────────────────────────────

const pct = (a: number, b: number) => (b > 0 ? ((a / b) * 100).toFixed(1) : '0.0');
const time = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const isBlock = (v: string) => v === 'blocked' || v === 'blocked-cname' || v === 'tcp53-refused';
const isBypass = (v: string) => ['ddr', 'canary', 'relay-seen', 'relay-blocked', 'doh-seen', 'doh-blocked', 'dot-refused'].includes(v);

/** Name and address of the device that had `ip` at `at` (now, without `at`); the address alone when no name is known. */
const who = (ip: string, at?: number) => {
  const name = named(holderAt(devices(), ip, at).device)?.name;
  return name ? `${name} · ${ip}` : ip;
};

/** The audit view: what Shield answered itself, why, and where (all from GET /api/dns). */
const ShieldAudit: Component<{ d: DnsLiveX }> = (props) => {
  const a = () => dnsAudit(props.d);
  return (
    <Panel title="Audit">
      <div class="l0-grid-3" aria-label="Shield audit totals">
        <div class="l0-card"><p class="l0-label">Lookups seen</p><p class="l0-card-kpi">{a().total.toLocaleString()}</p></div>
        <div class="l0-card"><p class="l0-label">Answered on this device</p><p class="l0-card-kpi">{a().answeredLocally.toLocaleString()}</p></div>
        <div class="l0-card"><p class="l0-label">Blocked or refused</p><p class="l0-card-kpi">{a().blocked.toLocaleString()}</p></div>
      </div>
      <p class="l0-label">Why lookups were stopped or answered locally</p>
      <Show when={a().reasons.length > 0} fallback={<div class="shield-empty">Nothing stopped yet.</div>}>
        <ul class="shield-list" aria-label="Verdicts, largest first">
          <For each={a().reasons.slice(0, 5)}>{(r) => (
            <li class="shield-list-row"><span>{VERDICT_LABEL[r.verdict] ?? r.verdict}</span><span>{r.count.toLocaleString()}</span></li>
          )}</For>
        </ul>
      </Show>
      <p class="l0-label">Per interface</p>
      <Show when={a().interfaces} fallback={<div class="shield-empty">This device build does not report per-interface counts yet. Per-device counts are under Devices.</div>}>
        <ul class="shield-list" aria-label="Per-interface DNS counters">
          <For each={a().interfaces!}>{(x) => (
            <li class="shield-list-row"><span class="shield-domain">{x.name}</span><span>{x.queries.toLocaleString()} queries · {x.blocked.toLocaleString()} blocked</span></li>
          )}</For>
        </ul>
      </Show>
      <div class="shield-scope-note">Counted on this device since start-up. Nothing here is sent to any other service.</div>
    </Panel>
  );
};

const ShieldLive: Component<{ d: DnsLive }> = (props) => {
  const [msg, setMsg] = createSignal('');
  onMount(() => { void refreshActions(); });
  const c = () => props.d.counters;
  const queries = () => Object.entries(c()).filter(([k]) => k !== 'unparsable').reduce((s, [, v]) => s + v, 0);
  const blocked = () => (c()['blocked'] ?? 0) + (c()['blocked-cname'] ?? 0) + (c()['tcp53-refused'] ?? 0);
  /** shield.rs `stat_unparsable`: passed unread (ADR 0023), and in none of the other counters. */
  const unread = () => c()['unparsable'] ?? 0;
  const bypassers = () => props.d.clients.filter((x) => x.bypass > 0);
  const l = () => props.d.lists;
  const [find, setFind] = createSignal('');
  const [blockedOnly, setBlockedOnly] = createSignal(false);
  const shown = createMemo(() => {
    const q = find().trim().toLowerCase();
    return props.d.recent.filter((r) => {
      if (blockedOnly() && !isBlock(r.verdict)) return false;
      if (!q) return true;
      const device = named(holderAt(devices(), r.client, r.ts).device)?.name ?? '';
      return [r.name, device, r.client].some((v) => v.toLowerCase().includes(q));
    });
  });
  /** What an action is about: a device with its name, and a name that was let through as it stands in the lookups below. */
  const nameOfTarget = (target: string, past = false) => domainText(targetText(devices(), target, past), props.d.recent.map((r) => r.name));
  /** The same for an action in force. A name that no lookup shows any more is told apart by the reason that was given for it. */
  const about = (a: ActiveAction) => {
    const text = nameOfTarget(a.target);
    const reason = text.startsWith('domain#') ? actionsView()?.audit.find((x) => x.ok && x.kind === a.kind && x.target === a.target)?.reason : '';
    return reason ? `${text} · "${reason}"` : text;
  };
  return (
    <div class="shield-grid">
      <div class="l0-grid-3" aria-label="Shield at a glance">
        <div class="l0-card"><p class="l0-label">Blocked since start-up</p><p class="l0-card-kpi">{blocked().toLocaleString()}</p></div>
        <div class="l0-card"><p class="l0-label">Hidden trackers caught</p><p class="l0-card-kpi">{(c()['blocked-cname'] ?? 0).toLocaleString()}</p></div>
        <div class="l0-card"><p class="l0-label">Share of lookups blocked</p><p class="l0-card-kpi">{pct(blocked(), queries())}%</p></div>
      </div>
      <Panel title="Lists and policy">
        <div class="shield-hero-stat">
            <div class="shield-statline">{blocked().toLocaleString()} blocked of {queries().toLocaleString()} lookups since start-up.</div>
            <Show when={unread() > 0}>
              <div class="shield-statline">
                Shield could not read {unread() === 1 ? '1 more message' : `${unread().toLocaleString()} more messages`} that devices sent as lookups, and let {unread() === 1 ? 'it' : 'them'} pass unfiltered, so that a fault never cuts your internet.
              </div>
            </Show>
            <div class="shield-statline">
              {l().blocked_domains.toLocaleString()} blocked + {l().allowed_domains.toLocaleString()} allowed domains
              {' · '}lists {l().block_file === 'loaded' ? (l().signed ? `signed by your operator key (generation ${l().generation})` : 'unsigned (standalone)') : l().block_file === 'refused' ? `REFUSED (${l().refused}) — not loaded` : 'none loaded'}
              {' · '}encrypted DNS {props.d.policy.encrypted_dns === 'block' ? 'refused' : 'allowed'} · Private Relay {props.d.policy.private_relay === 'block' ? 'blocked' : 'reported'}
            </div>
            <Show when={l().truncated > 0}>
              <div class="shield-statline">
                Your lists are longer than this device can hold: {l().truncated === 1 ? '1 name was' : `${l().truncated.toLocaleString()} names were`} left out.
              </div>
            </Show>
            <div class="shield-statline">
              Protection settings (block / allow lists, encrypted-DNS and Private Relay policy) come from the files signed with your
              operator key — change them by re-signing. For a temporary exception use "Allow 1 h" on a blocked query below; it expires by itself.
            </div>
        </div>
        <Show when={bypassers().length > 0}>
          <div class="plan-diff-warn" role="status">
            {bypassers().length} device{bypassers().length > 1 ? 's' : ''} tried to resolve outside Shield:{' '}
            {bypassers().map((x) => `${who(x.ip)} (${VERDICT_LABEL[x.last_bypass ?? ''] ?? x.last_bypass})`).join(', ')}.
            Shield answers these so the device falls back to filtered DNS; a device that insists on encrypted DNS is not filtered.
          </div>
        </Show>
      </Panel>

      <ShieldAudit d={props.d as DnsLiveX} />

      <div class="shield-two-col">
        <Panel title="Top blocked">
          <Show when={props.d.top_blocked.length > 0} fallback={<div class="shield-empty">Nothing blocked yet.</div>}>
            <ul class="shield-cats">
              <For each={props.d.top_blocked.slice(0, 12)}>
                {(t) => (
                  <li class="shield-cat-row">
                    <span class="shield-cat-label">{t.name}</span>
                    <span class="shield-cat-bar" aria-hidden="true">
                      <span class="shield-cat-fill" style={{ width: `${(t.count / Math.max(1, props.d.top_blocked[0].count)) * 100}%` }} />
                    </span>
                    <span class="shield-cat-count">{t.count.toLocaleString()}</span>
                  </li>
                )}
              </For>
            </ul>
          </Show>
        </Panel>
        <Panel title="Devices">
          <Show when={props.d.clients.length > 0} fallback={<div class="shield-empty">No DNS queries yet.</div>}>
            <ul class="shield-list">
              <For each={[...props.d.clients].sort((a, b) => b.queries - a.queries)}>
                {(x) => (
                  <li class="shield-list-row">
                    <span class="shield-domain">{who(x.ip)}</span>
                    <span>{x.queries.toLocaleString()} queries · {x.blocked.toLocaleString()} blocked{x.bypass > 0 ? ` · ${x.bypass} bypass signals` : ''}</span>
                    <button class="shield-remove" title="Hold internet traffic from and to this address for 1 hour (ends by itself). Traffic between two devices in your network goes on."
                      onClick={async () => setMsg(await promptAndRun('hold_ip', x.ip, 3600))}>Hold 1 h</button>
                    <button class="shield-remove" title="Pause Shield's blocklists for this device for 1 hour (device password; bypass controls stay on)"
                      onClick={async () => setMsg(await promptAndRun('shield_pause', x.ip, 3600))}>Pause 1 h</button>
                  </li>
                )}
              </For>
            </ul>
          </Show>
        </Panel>
      </div>

      <Panel title="Recent lookups">
        <label class="l0-label" for="shield-find">Find a name, device or address</label>
        <div class="shield-add-row">
          <input
            id="shield-find"
            class="shield-add-input"
            type="search"
            value={find()}
            onInput={(e) => setFind(e.currentTarget.value)}
            autocomplete="off"
            spellcheck={false}
          />
          <button
            class={`hp-btn${blockedOnly() ? ' hp-btn--primary' : ''}`}
            onClick={() => setBlockedOnly(v => !v)}
            aria-pressed={blockedOnly()}
          >
            <Show when={blockedOnly()}>
              <svg aria-hidden="true" width="13" height="13" viewBox="0 0 24 24" fill="none"
                stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M20 6 9 17l-5-5" />
              </svg>
            </Show>
            Blocked only
          </button>
        </div>
        <Show when={props.d.recent.length > 0} fallback={<div class="shield-empty">The query log is empty.</div>}>
          <Show when={shown().length > 0} fallback={<div class="shield-empty" role="status">No lookup matches.</div>}>
          <ul class="shield-list" aria-label="Recent DNS queries, newest first">
            <For each={shown()}>
              {(r: DnsLiveX['recent'][number]) => (
                <li class={`shield-list-row${isBlock(r.verdict) ? ' shield-cat-row--threat' : ''}`}>
                  <span class="shield-domain">{r.name}</span>
                  <span>{QTYPE[r.qtype] ?? r.qtype} · {who(r.client, r.ts)} · {time(r.ts)} · {isBlock(r.verdict) || isBypass(r.verdict) ? <strong>{VERDICT_LABEL[r.verdict] ?? r.verdict}</strong> : (VERDICT_LABEL[r.verdict] ?? r.verdict)}
                    <Show when={(isBlock(r.verdict) || isBypass(r.verdict)) && blockSource(r, props.d.lists)}><span class="shield-source"> · rule: {blockSource(r, props.d.lists)}</span></Show></span>
                  <Show when={r.verdict === 'blocked' || r.verdict === 'blocked-cname'}>
                    <Show when={!staysBlocked(r)} fallback={<span class="shield-source">Stays blocked: your list marks it as {r.category}.</span>}>
                      <button class="shield-remove" title="Let this name through for 1 hour (device password required)"
                        onClick={async () => setMsg(await promptAndRun('shield_allow', r.name, 3600))}>Allow 1 h</button>
                    </Show>
                  </Show>
                </li>
              )}
            </For>
          </ul>
          </Show>
          <div class="shield-scope-note">
            Shown: {shown().length.toLocaleString()} of {props.d.recent.length.toLocaleString()}. These are the latest lookups the device sent, not everything it ever saw.
          </div>
        </Show>
      </Panel>

      <Answer text={msg()} class="shield-scope-note" style={{ margin: 0 }} />
      <Panel title="Temporary actions">
        <Show when={protectiveActions().length > 0} fallback={<div class="shield-empty">No temporary actions in force. Every action expires on its own; a reboot clears them all.</div>}>
          <ul class="shield-list">
            <For each={protectiveActions()}>
              {(a) => (
                <li class="shield-list-row">
                  <span class="shield-domain">{a.kind.replace('_', ' ')} · {about(a)}</span>
                  <span>{a.expires_in_s ? `${Math.ceil(a.expires_in_s / 60)} min left` : 'in force'}</span>
                  <button class="shield-remove" onClick={async () => setMsg(await revokeAction(a, about(a)))}>End now</button>
                </li>
              )}
            </For>
          </ul>
        </Show>
        <Show when={(actionsView()?.audit.length ?? 0) > 0}>
          <ul class="shield-list" aria-label="Audit log, newest first">
            <For each={actionsView()!.audit.slice(0, 15)}>
              {(x) => <li class="shield-list-row"><span>{x.kind.replace('_', ' ')} · {nameOfTarget(x.target, true)}</span><span>{x.ok ? 'accepted' : `refused: ${x.result}`} · "{x.reason}" · session {x.session}</span></li>}
            </For>
          </ul>
        </Show>
      </Panel>

      <div class="shield-scope-note">
        The lists (BLOCK.TXT / ALLOW.TXT) are signed. They come with the image or by upload. The query log stays on this device,
        in memory only. It holds the last 256 lookups, and this page shows the newest 100.
      </div>
    </div>
  );
};

// ── ShieldApp (root island) ────────────────────────────────────────────────────

const ShieldApp: Component = () => {
  const [level,     setLevel]     = createSignal<ProtectionLevel>('balanced');
  const [allowList, setAllowList] = createSignal<ListEntry[]>(INITIAL_ALLOW);
  const [blockList, setBlockList] = createSignal<ListEntry[]>(INITIAL_BLOCK);
  const [pending,   setPending]   = createSignal<ShieldChange | null>(null);
  const [tab,       setTab]       = createSignal<'allow' | 'block'>('block');
  onMount(() => { startDnsLive(); void refetchDevices(); });

  const categories = INITIAL_CATEGORIES;
  const maxCat = Math.max(...categories.map(c => c.blocked), 1);
  const hasPending = createMemo(() => pending() !== null);

  const malwareTotal = createMemo(() =>
    categories.filter(c => c.threat).reduce((s, c) => s + c.blocked, 0)
  );

  // ── Enqueue / apply (plan-as-diff) ───────────────────────────────────────
  function enqueue(c: ShieldChange) { setPending(c); }
  function cancel() { setPending(null); }

  function apply() {
    const ch = pending();
    if (!ch) return;
    batch(() => {
      switch (ch.kind) {
        case 'set-level':    if (ch.level) setLevel(ch.level); break;
        case 'add-allow':    setAllowList(p => [...p, { domain: ch.domain!, source: 'user', addedBy: 'You' }]); break;
        case 'remove-allow': setAllowList(p => p.filter(e => e.domain !== ch.domain)); break;
        case 'add-block':    setBlockList(p => [...p, { domain: ch.domain!, source: 'user', addedBy: 'You' }]); break;
        case 'remove-block': setBlockList(p => p.filter(e => e.domain !== ch.domain)); break;
      }
      setPending(null);
    });
  }

  function pickLevel(l: ProtectionLevel) {
    if (l === level() || hasPending()) return;
    enqueue(buildShieldChange('set-level', { level: l }));
  }

  return (
    <>
      <AppShell path="/network/dns">

      <main class="l0-main" aria-label="Shield">

        <PageHeader
          title="Shield"
          status={dnsLive()
            ? 'On for every device. Blocking ads, trackers and dangerous sites, answered on this device.'
            : 'Blocking ads, trackers and malware on every device.'}
        />

        <Show when={dnsLive()} fallback={
        <Show when={dnsState() === 'absent' && !substrate()} fallback={<div class="shield-empty" role="status">{dnsState() === 'absent' ? 'This device build does not serve Shield (no /api/dns), so there is nothing to show here.' : ''}{dnsFailures() >= 3 ? 'Still waiting for the device — retrying every 10 s…' : 'Loading Shield data from the device…'}</div>}>
        <div class="shield-grid">

          {/* KPI cards, then the protection level (wireframe "Shield") */}
          <div class="l0-grid-3" aria-label="Shield at a glance">
            <div class="l0-card"><p class="l0-label">Ads and trackers today</p><p class="l0-card-kpi">{SHIELD_TOTALS.blockedToday.toLocaleString()}</p></div>
            <div class="l0-card"><p class="l0-label">Malware and miners</p><p class="l0-card-kpi">{malwareTotal().toLocaleString()}</p></div>
            <div class="l0-card"><p class="l0-label">Share of lookups blocked</p><p class="l0-card-kpi">{(SHIELD_TOTALS.blockedToday / SHIELD_TOTALS.queriesToday * 100).toFixed(1)}%</p></div>
          </div>
          <Panel title="Protection level">
            <div class="shield-levels" role="group" aria-label="Protection level">
              <For each={LEVELS}>
                {(l) => (
                  <button
                    class={`shield-level-btn${level() === l ? ' shield-level-btn--active' : ''}`}
                    onClick={() => pickLevel(l)}
                    disabled={hasPending()}
                    aria-pressed={level() === l}
                  >
                    <span class="shield-level-name">{LEVEL_INFO[l].label}</span>
                    <span class="shield-level-blurb">{LEVEL_INFO[l].blurb}</span>
                  </button>
                )}
              </For>
            </div>
          </Panel>

          {/* Board "Shield": top blocked today — domain · count · which device */}
          <Panel title="Top blocked today">
            <ul class="shield-list">
              <For each={SAMPLE_TOP}>{([d, n, who]) => (
                <li class="shield-list-row"><span class="shield-domain">{d}</span><span>{n.toLocaleString()} · {who}</span></li>
              )}</For>
            </ul>
          </Panel>

          <div class="shield-two-col">

            {/* Category breakdown */}
            <Panel title="Blocked today, by kind">
              <ul class="shield-cats">
                <For each={categories}>
                  {(c) => (
                    <li class={`shield-cat-row${c.threat ? ' shield-cat-row--threat' : ''}`}>
                      <span class="shield-cat-label">{c.label}</span>
                      <span class="shield-cat-bar" aria-hidden="true">
                        <span class="shield-cat-fill" style={{ width: `${(c.blocked / maxCat) * 100}%` }} />
                      </span>
                      <span class="shield-cat-count">{c.blocked.toLocaleString()}</span>
                    </li>
                  )}
                </For>
              </ul>
            </Panel>

            {/* Allow / Block lists */}
            <Panel title="Your lists">
              <div class="shield-tabs" role="tablist">
                <button
                  class={`shield-tab${tab() === 'block' ? ' shield-tab--active' : ''}`}
                  onClick={() => setTab('block')} role="tab" aria-selected={tab() === 'block'}
                >Block list <span class="shield-tab-count">{blockList().length}</span></button>
                <button
                  class={`shield-tab${tab() === 'allow' ? ' shield-tab--active' : ''}`}
                  onClick={() => setTab('allow')} role="tab" aria-selected={tab() === 'allow'}
                >Allow list <span class="shield-tab-count">{allowList().length}</span></button>
              </div>

              <Show when={tab() === 'block'}>
                <ListBlock
                  entries={blockList}
                  emptyHint="Nothing manually blocked — categories above are handled automatically."
                  inputLabel="Add a domain to block"
                  disabled={hasPending}
                  onAdd={(d) => enqueue(buildShieldChange('add-block', { domain: d }))}
                  onRemove={(d) => enqueue(buildShieldChange('remove-block', { domain: d }))}
                />
              </Show>
              <Show when={tab() === 'allow'}>
                <ListBlock
                  entries={allowList}
                  emptyHint="Nothing manually allowed yet."
                  inputLabel="Add a domain to always allow"
                  disabled={hasPending}
                  onAdd={(d) => enqueue(buildShieldChange('add-allow', { domain: d }))}
                  onRemove={(d) => enqueue(buildShieldChange('remove-allow', { domain: d }))}
                />
              </Show>
            </Panel>
          </div>

          {/* Scope note */}
          <div class="shield-scope-note">
            Applies to all devices. Set per-bubble exceptions in{' '}
            <a href="/network/map">My Network →</a>
          </div>
        </div>
        </Show>
        }>
          {(d) => <ShieldLive d={d()} />}
        </Show>

        {/* Footer hint (sample layout only — on a device the lists are operator-signed files) */}
        <Show when={dnsState() === 'absent'}>
        <div class="net-footer-hint" aria-hidden="true">
          Add a domain to block or allow — every change shows a preview before it applies.
          <span class="net-footer-sep"> · </span>
          <button class="net-copilot-hint" onClick={() => setCopilotOpen(true)}>
            ⌘K — "unblock youtube on the kids' iPad"
          </button>
        </div>
        </Show>

      </main>

      {/* Plan-as-diff strip */}
      <Show when={pending()}>
        {(ch) => <PlanStrip change={ch()} onApply={apply} onCancel={cancel} />}
      </Show>

      </AppShell>
    </>
  );
};

export default ShieldApp;
