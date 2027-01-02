/**
 * ownerRules — ADR 0055 durable owner rules (heqk `/api/owner-rules`): the operator's own changes on
 * top of the signed baseline, kept in the sealed journal.
 *
 *   kinds: device_policy (a device's zone, by MAC) · shield_profile (by MAC) · shield_allow /
 *          shield_block (by domain)
 *
 * The plan-as-diff flow (FR-08) maps onto it exactly:
 *   preview  → POST dry_run=1 (nothing written) → PlanDiff lines (before → after, shadowed_by)
 *   approve  → POST permanent=true + owner_key re-authentication → journal seq        = Staged
 *   verify   → GET: the rule exists and is `effective`, not `shadowed_by` a pinned signed line
 *              → Applied and verified, or Failed with the device's own reason
 */
import { createSignal } from 'solid-js';
import { fetchJson } from './api';
import { post } from './actions';
import { approve } from './approve';
import type { ApplyUpdate, DiffLine } from '../components/PlanDiff';
import { refusedText } from './refused';

export type OwnerKind = 'device_policy' | 'shield_profile' | 'shield_allow' | 'shield_block' | 'device_label';
export interface OwnerRule { seq: number; kind: OwnerKind | string; target: string; value: string; effective: boolean; shadowed_by: string | null }
export interface OwnerRulesView {
  persistent: boolean;
  journal: { records: number; damaged: boolean; full: boolean };
  rules: OwnerRule[];
  refused: { ms: number; session: string; why: string }[];
}
export interface OwnerChange { op: 'set' | 'remove'; kind: OwnerKind; target: string; value?: string }
interface Outcome { ok: boolean; seq?: number; dry_run?: boolean; before?: string; after?: string; shadowed_by?: string | null; refused?: string;
  /** A dry run only: where this request came from (`asker_kind` in ownerapi.rs). Not sent before 2027-01-01. */
  asker?: { path: 'device' | 'management' | 'unknown'; mac: string | null } }

export const [ownerRules, setOwnerRules] = createSignal<OwnerRulesView | null>(null);

export async function refreshOwnerRules(): Promise<OwnerRulesView | null> {
  try {
    const v = await fetchJson<OwnerRulesView>('/api/owner-rules');
    setOwnerRules(v);
    return v;
  } catch {
    return null;
  }
}

function fields(c: OwnerChange, reason: string): Record<string, string> {
  const f: Record<string, string> = { op: c.op, kind: c.kind, target: c.target, reason };
  if (c.value) f.value = c.value;
  return f;
}

export const KIND_LABEL: Record<string, string> = {
  device_policy: 'Device zone', shield_profile: 'Shield profile', shield_allow: 'Always allow', shield_block: 'Always block', device_label: 'Name', new_devices: 'New devices',
};

/** The setting for new devices is kept as one owner rule. It has no target, and `/api/owner-rules` does not change it
 *  (`ownerapi.rs`): that is done on My Network. */
export const NEW_DEVICES_KIND = 'new_devices';

/** The zones without a way to Mission Control (`allows` in devpolicy.rs: `Dest::DeviceMgmt`). */
const NO_MISSION_CONTROL = ['internet_only', 'quarantine'];

/** What moving the device `mac` to such a zone means for whoever asks; '' when they ask from somewhere else. A device that
 *  cannot tell who asks, or does not say it, leaves it as a question. */
export function lockout(mac: string, asker: Outcome['asker']): string {
  const back = 'you lose Mission Control on it, and you need another device to change this back.';
  if (asker?.path === 'management') return '';
  if (asker?.path === 'device' && asker.mac) return asker.mac.toLowerCase() === mac.toLowerCase() ? `You are using this device now. With this change ${back}` : '';
  return `Is this the device that you are using now? Then ${back}`;
}

/**
 * Why a Shield rule would change nothing for this name; '' when it takes effect. Shield decides some names before it reads the
 * owner's rules (`classify` in shield.rs, 2026-12-31). The preview says how the name is answered now (`before`), and that names
 * the reason in words. heqk says it too since 2027-01-01, in general (`shadowed_by`); before that its `after` did not know these names.
 */
export function shieldRuleIdle(kind: string, before: string): string {
  if (kind === 'shield_allow' && ['doh-blocked', 'relay-blocked', 'ddr', 'canary'].includes(before)) {
    return 'This rule would not open the name. It belongs to encrypted DNS or Private Relay, and Shield refuses those before it reads your rules.';
  }
  if (kind === 'shield_block' && before === 'floor') {
    return 'This rule would not block the name. Devices need it to check their connection, the time or a certificate, so Shield always lets it pass.';
  }
  if (kind === 'shield_block' && ['doh-seen', 'relay-seen'].includes(before)) {
    return 'This rule would not block the name. It belongs to encrypted DNS or Private Relay, which your Shield settings allow, and Shield decides that before it reads your rules.';
  }
  if (kind === 'shield_block' && ['doh-blocked', 'relay-blocked', 'ddr', 'canary'].includes(before)) {
    return 'This rule would change nothing. Shield refuses this name already, before it reads your rules.';
  }
  if (kind === 'shield_allow' && ['floor', 'doh-seen', 'relay-seen'].includes(before)) {
    return 'This rule would change nothing. Shield lets this name pass already, before it reads your rules.';
  }
  return '';
}

/** The device's reason why a rule has no effect (`shadowed_by` in ownerapi.rs), in words that stand after "no effect:". */
const NO_EFFECT: Record<string, string> = {
  'signed DEVICES.TXT line (pinned)': 'the signed device list (DEVICES.TXT) fixes this device',
  "Shield decides this name before the owner's rules": 'Shield decides this name before it reads your rules',
  'signed allow list, or a temporary exception': 'the signed allow list or a temporary exception lets this name pass',
  'confirmed malicious (threat-intel IOC or malware / phishing list)': 'the name is on a list of malware, phishing or known attackers',
};
export const noEffect = (why: string | null | undefined): string => (why ? NO_EFFECT[why] ?? why : 'the signed settings come first');

/** Dry run: what the device WOULD do. Throws with the device's refusal. */
export async function previewOwnerChange(c: OwnerChange): Promise<{ lines: DiffLine[]; warnings: string[] }> {
  const o = await post<Outcome>('/api/owner-rules', { ...fields(c, 'preview from Mission Control'), dry_run: '1' });
  if (!o.ok) throw new Error(refusedText(o.refused, 'The device refused the preview'));
  const label = KIND_LABEL[c.kind] ?? c.kind;
  const idle = c.op === 'set' ? shieldRuleIdle(c.kind, o.before ?? '') : '';
  const lines: DiffLine[] = [
    { kind: c.op === 'remove' ? 'removed' : 'changed', text: c.kind === 'device_label'
      ? `${label} · ${c.target}: ${c.op === 'set' ? `"${c.value}"` : 'back to the signed name (DEVICES.TXT), if any'}`
      : `${label} · ${c.target}: ${o.before} → ${idle ? o.before : o.after}` },
  ];
  const warnings: string[] = [];
  if (idle) warnings.push(idle);
  if (c.kind === 'device_policy' && !o.shadowed_by && NO_MISSION_CONTROL.includes(o.after ?? '') && !NO_MISSION_CONTROL.includes(o.before ?? '')) {
    const means = lockout(c.target, o.asker);
    if (means) warnings.push(means);
  }
  if (o.shadowed_by && !idle) warnings.push(`This would be recorded but not take effect: ${noEffect(o.shadowed_by)}.`);
  if (ownerRules() && !ownerRules()!.persistent) warnings.push('This device has no persistent journal: the rule lasts until the next restart.');
  return { lines, warnings };
}

/** Approve: ask for a reason and the owner key, then write permanently. Returns the journal seq as id. */
export async function applyOwnerChange(c: OwnerChange): Promise<{ id: string; note: string }> {
  const a = await approve({ title: 'Make this a permanent rule?', body: `${KIND_LABEL[c.kind] ?? c.kind} for ${c.target}. The device writes it to its journal and keeps it across restarts.`, confirm: 'Approve', reason: {}, key: {} });
  if (!a) throw new Error('Cancelled.');
  const o = await post<Outcome>('/api/owner-rules', { ...fields(c, a.reason), permanent: 'true', owner_key: a.key });
  if (!o.ok) throw new Error(refusedText(o.refused));
  return { id: `${c.kind}|${c.target}|${o.seq ?? 0}`, note: `Journal record ${o.seq}.` };
}

/** PlanDiff `watch`: read the rules back and report what the device actually enforces. */
export function verifyOwnerChange(c: OwnerChange, onVerified?: () => void) {
  return (id: string, update: (u: ApplyUpdate) => void): (() => void) => {
    let stop = false;
    const wroteSeq = Number(id.split('|').pop()) || 0;
    const volatileNote = 'This device has no persistent journal, so the change is lost at the next restart.';
    update({ state: 'applying' });
    void (async () => {
      for (let i = 0; i < 5 && !stop; i++) {
        const v = await refreshOwnerRules();
        // Match by (kind, target) and seq ≥ the record just written — never by position (a re-set rule
        // keeps one row; compaction renumbers).
        const r = v?.rules.find((x) => x.kind === c.kind && x.target.toLowerCase() === c.target.toLowerCase() && x.seq >= wroteSeq);
        const gone = !v?.rules.some((x) => x.kind === c.kind && x.target.toLowerCase() === c.target.toLowerCase());
        if (c.op === 'remove' && v && gone) {
          onVerified?.();
          if (v.persistent) update({ state: 'verified', detail: 'The rule is gone; the signed baseline applies again.' });
          else update({ state: 'volatile', detail: `The rule is gone for now. ${volatileNote}` });
          return;
        }
        if (c.op === 'set' && r) {
          if (!r.effective) { update({ state: 'failed', detail: `Recorded, but it does not take effect: ${noEffect(r.shadowed_by)}.` }); return; }
          onVerified?.();
          if (!v!.persistent) update({ state: 'volatile', detail: `In effect now. ${volatileNote}` });
          else update({ state: 'verified', detail: c.kind === 'device_policy' || c.kind === 'shield_profile' ? `${KIND_LABEL[c.kind]} is now ${r.value.replace('_', ' ')}.` : c.kind === 'device_label' ? `The device is now called "${r.value}".` : 'The rule is in effect.' });
          return;
        }
        await new Promise((res) => setTimeout(res, 1000));
      }
      if (!stop) update({ state: 'failed', detail: 'The device did not report the change back. Check Protect → Owner rules.' });
    })();
    return () => { stop = true; };
  };
}

/* ── Remove all owner rules (ADR 0055 D7/D8: heqk `POST /api/owner-rules/revoke-all`, `op=revoke_all`) ──
 * One journal record clears every owner rule (zones, Shield profiles, always-allow / always-block, names) and ends
 * every LAN-access exception. The signed baseline and the management floor are untouched. Same guards as a single
 * rule: a dry run first, then a reason + owner-key re-authentication + permanent=true, then read back. */

export interface LanBlock { device: string; dst: string; dport: number; proto: string; count: number; last_seen_s_ago: number }
/** Packets since the device started; a key is absent when the device does not report it. */
export interface LanCounts { refused?: number; allowed_by_owner?: number; allowed_by_policy?: number; exception_refused_by_guardrail?: number }
interface LanAccessView { exceptions: { device?: string; dst?: string }[]; blocked?: LanBlock[]; counts?: LanCounts }
export const [lanExceptions, setLanExceptions] = createSignal<number | null>(null);
/** Refused upstream connections: undefined until first read, null when the device does not report them. */
export const [lanBlocked, setLanBlocked] = createSignal<{ list: LanBlock[]; refused: number | null; counts: LanCounts } | null | undefined>(undefined);

/** Reads `/api/lan-access`. Returns the count of exceptions in force, or null when the device does not report it. */
export async function refreshLanExceptions(): Promise<number | null> {
  try {
    const v = await fetchJson<LanAccessView>('/api/lan-access');
    const n = Array.isArray(v.exceptions) ? v.exceptions.length : null;
    setLanExceptions(n);
    setLanBlocked(Array.isArray(v.blocked) ? { list: v.blocked, refused: v.counts?.refused ?? null, counts: v.counts ?? {} } : null);
    return n;
  } catch {
    setLanBlocked(null);
    setLanExceptions(null);
    return null;
  }
}

/** Dry run: the device confirms it would accept the revoke; the lines list what goes, read from the device. */
export async function previewRevokeAll(): Promise<{ lines: DiffLine[]; warnings: string[] }> {
  const o = await post<Outcome>('/api/owner-rules/revoke-all', { op: 'revoke_all', reason: 'preview from Mission Control', dry_run: '1' });
  if (!o.ok) throw new Error(refusedText(o.refused, 'The device refused the preview'));
  const v = await refreshOwnerRules();
  const lan = await refreshLanExceptions();
  const lines: DiffLine[] = (v?.rules ?? []).map((r) => ({
    kind: 'removed' as const,
    text: `${r.kind === NEW_DEVICES_KIND ? `${KIND_LABEL[r.kind]} (${r.value.replace('_', ' ')})` : `${KIND_LABEL[r.kind] ?? r.kind} · ${r.target}`}${r.kind === 'device_policy' || r.kind === 'shield_profile' ? ` (${r.value})` : ''}`,
  }));
  if (lan === null) lines.push({ kind: 'removed', text: 'Any LAN-access exceptions in force (this device did not list them)' });
  else if (lan > 0) lines.push({ kind: 'removed', text: `LAN-access exceptions · ${lan} in force` });
  lines.push({ kind: 'unchanged', text: 'Signed baseline (DEVICES.TXT, policy, Shield) and management access' });
  const warnings: string[] = [];
  if (!v) warnings.push('The device did not list its owner rules, so the list above may be incomplete.');
  if (v?.rules.some((r) => r.kind === NEW_DEVICES_KIND && r.value !== 'full')) warnings.push('New devices get full access again, also the ones that wait for your approval now.');
  if (v && v.rules.length === 0 && !lan) warnings.push('There are no owner rules to remove. Approving still writes a "start over" record to the journal.');
  return { lines, warnings };
}

/** Approve: reason + owner key, then one permanent "start over" record. */
export async function applyRevokeAll(): Promise<{ id: string; note: string }> {
  const a = await approve({
    title: 'Remove every owner rule?',
    body: 'Every rule you added on this device ends, and LAN-access exceptions end too. The signed baseline applies as shipped. This cannot be undone; you would add the rules again one by one.',
    confirm: 'Remove all', destructive: true, reason: {}, key: {},
  });
  if (!a) throw new Error('Cancelled.');
  const o = await post<Outcome>('/api/owner-rules/revoke-all', { op: 'revoke_all', reason: a.reason, permanent: 'true', owner_key: a.key });
  if (!o.ok) throw new Error(refusedText(o.refused));
  return { id: `revoke_all|${o.seq ?? 0}`, note: `Journal record ${o.seq}.` };
}

/** PlanDiff `watch`: verified only when the device reports no owner rules and no LAN-access exceptions. */
export function verifyRevokeAll(onVerified?: () => void) {
  return (_id: string, update: (u: ApplyUpdate) => void): (() => void) => {
    let stop = false;
    update({ state: 'applying' });
    void (async () => {
      for (let i = 0; i < 5 && !stop; i++) {
        const v = await refreshOwnerRules();
        const lan = await refreshLanExceptions();
        if (v && v.rules.length === 0 && !lan) {
          onVerified?.();
          update({ state: 'verified', detail: `No owner rules are left${lan === null ? '' : ' and no LAN-access exceptions'}; the signed baseline applies.` });
          return;
        }
        await new Promise((res) => setTimeout(res, 1000));
      }
      if (!stop) update({ state: 'failed', detail: 'The device still reports owner rules. Check the list on Protect → Rules.' });
    })();
    return () => { stop = true; };
  };
}

/** device_label grammar, as heqk checks it: 1–31 printable ASCII — letters, digits, space and . _ - ' ( ) , —
 *  no leading or trailing space. Returns the problem, or '' when valid. */
export function checkLabel(v: string): string {
  if (!v.length) return '';
  if (v.length > 31) return 'At most 31 characters.';
  if (!/^[A-Za-z0-9 ._\-'(),]+$/.test(v)) return "Letters, digits, spaces and . _ - ' ( ) , only (no accents or quotes).";
  if (v !== v.trim()) return 'No space at the start or end.';
  return '';
}
