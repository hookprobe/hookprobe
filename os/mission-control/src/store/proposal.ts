/**
 * proposal — Neuro M8 (doc 57): the deterministic policy compiler, ported line for line from the doc 29 reference
 * (tools/neuro_policy/hqprop.py). Pure and synchronous: no Solid, no fetch, no clock. Byte-for-byte agreement with
 * the reference is gated by tests/unit/proposal.test.ts over tools/neuro_policy/vectors_v2.json.
 *
 * It only PROPOSES. Nothing here applies anything: the owner approves in Investigate, and the device's existing
 * ADR 0053 action path (POST /api/actions) validates, applies, audits and expires the action on its own clock.
 * It reads only device-made fields (category, the verdict class the kernel appends to rule_msg, src_ip, id, ts,
 * the inventory's ip/mac). No free text — rule messages, hostnames, DNS names — reaches a proposal.
 */
import { sha256HexSync } from './sha256.ts';

export const COMPILER_VER = 2;
export type Action = 'hold_ip' | 'isolate_device' | 'restrict_lan_only' | 'restrict_internet_only' | 'block_domain' | 'shield_profile_strict';
const ACTIONS: Record<string, 'session' | 'durable'> = {
  hold_ip: 'session', isolate_device: 'session', restrict_lan_only: 'durable',
  restrict_internet_only: 'durable', block_domain: 'durable', shield_profile_strict: 'durable',
};
const LOOSENING = new Set(['allow_domain', 'full_access', 'shield_off', 'unquarantine']);
const SESSION_TTL: [number, number] = [60, 86400];
const FIELDS = ['magic', 'prop_id', 'compiler_ver', 'rules_ver', 'device_id', 'target', 'action', 'scope', 'ttl_s',
  'confidence', 'evidence', 'reason_code', 'expires_at', 'nonce', 'issued_at', 'revokes'] as const;
const SAFE = /^[A-Za-z0-9._:\-]*$/;

export interface Rule {
  reason_code: string;
  target?: 'device' | 'ip' | 'ip_mac';
  requires: { l0?: string[]; l0_confirmed?: boolean; cls_high?: boolean; dna_novel?: boolean };
  confidence: 'low' | 'medium' | 'high';
  action: Action;
  scope: 'session' | 'durable';
  ttl_s: number;
}
export interface Rules { rules_ver: number; proposal_validity_s: number; durable_ttl_max_s: number; rule: Rule[] }

/** Doc 57 rule table v2 — must equal tools/neuro_policy/rules_v2.toml (gated by the unit test). Shipped inside the
 *  signed heqk image with the rest of Mission Control, so the image signature covers it. */
export const RULES_V2: Rules = {
  rules_ver: 2, proposal_validity_s: 1800, durable_ttl_max_s: 604800,
  rule: [
    { reason_code: 'scan.confirmed', target: 'device', requires: { l0: ['port_scan'], l0_confirmed: true }, confidence: 'high', action: 'isolate_device', scope: 'session', ttl_s: 3600 },
    { reason_code: 'scan.confirmed.ip', target: 'ip', requires: { l0: ['port_scan'], l0_confirmed: true }, confidence: 'high', action: 'hold_ip', scope: 'session', ttl_s: 3600 },
    { reason_code: 'exfil.volume+novel+cls', target: 'ip_mac', requires: { l0: ['exfiltration'], cls_high: true, dna_novel: true }, confidence: 'high', action: 'hold_ip', scope: 'session', ttl_s: 14400 },
    { reason_code: 'beacon.periodic+cls', target: 'ip_mac', requires: { l0: ['beaconing'], cls_high: true }, confidence: 'medium', action: 'hold_ip', scope: 'session', ttl_s: 3600 },
  ],
};

/** Same checks as the reference's load_rules: nothing loosening, scope matches, TTL in range, known target form. */
export function checkRules(r: Rules): void {
  for (const rule of r.rule) {
    if (!(rule.action in ACTIONS) || LOOSENING.has(rule.action)) throw new Error(`rule action ${rule.action}`);
    if (rule.scope !== ACTIONS[rule.action] && rule.action !== 'isolate_device') throw new Error('rule scope');
    const [lo, hi] = rule.scope === 'session' ? SESSION_TTL : [60, r.durable_ttl_max_s];
    if (!(lo <= rule.ttl_s && rule.ttl_s <= hi)) throw new Error('rule ttl');
    if (![undefined, 'device', 'ip', 'ip_mac'].includes(rule.target)) throw new Error('rule target');
    if (rule.target === 'device' && rule.action !== 'isolate_device') throw new Error('rule target/action');
  }
}

export interface L0 { category: string; confirmed: boolean; incident: string }
export interface Evidence {
  gateway: string;
  target: { kind: string; id: string; mac?: string };
  l0: L0[];
  cls: { high?: boolean; run?: string; model?: string } | null;
  dna: { novel_dest?: boolean; record?: string };
}
export interface Proposal {
  magic: 'HQPROP1'; prop_id: string; compiler_ver: number; rules_ver: number; device_id: string; target: string;
  action: Action; scope: 'session' | 'durable'; ttl_s: number; confidence: string; evidence: string[];
  reason_code: string; expires_at: number; nonce: string; issued_at: number; revokes: string;
}

/** Evidence references must be identifiers, never content: anything else throws. */
function ref(x: unknown): string {
  const s = String(x);
  if (!SAFE.test(s) || s.length > 64) throw new Error('evidence reference is not an identifier');
  return s;
}

/** Python's sorted() on ASCII strings: code-point order. */
const byCodePoint = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export function compile(evidence: Evidence, rules: Rules, inventory: Set<string>, now: number): Proposal | null {
  const t = evidence.target ?? ({} as Evidence['target']);
  const kind = t.kind;
  if (kind !== 'device' && kind !== 'ip') return null;
  if (kind === 'device' && !inventory.has(t.id)) return null;
  const anchored = kind === 'device' || !!t.mac;
  const l0 = evidence.l0 ?? [];
  const cats = new Set(l0.map((e) => e.category));
  const confirmed = l0.some((e) => e.confirmed);
  const clsHigh = !!evidence.cls?.high;
  const novel = !!evidence.dna?.novel_dest;
  for (const rule of rules.rule) {
    const want = rule.target;
    if (want === 'device' && kind !== 'device') continue;
    if (want === 'ip' && kind !== 'ip') continue;
    if ((want === undefined || want === 'ip_mac') && !anchored) continue;
    if (want === 'ip_mac' && kind !== 'ip') continue;
    const q = rule.requires;
    if (!(q.l0 ?? []).every((c) => cats.has(c))) continue;
    if (q.l0_confirmed && !confirmed) continue;
    if (q.cls_high && !clsHigh) continue;
    if (q.dna_novel && !novel) continue;
    const refs = [...new Set(l0.filter((e) => e.incident).map((e) => ref(e.incident)))].sort(byCodePoint);
    if (evidence.cls) refs.push('cls:' + ref(evidence.cls.run ?? ''), 'model:' + ref(evidence.cls.model ?? ''));
    if (evidence.dna?.record) refs.push('dna:' + ref(evidence.dna.record));
    const target = `${kind}:${ref(t.id)}` + (kind === 'ip' && t.mac ? '@' + ref(t.mac) : '');
    const h = sha256HexSync([ref(evidence.gateway), target, rule.reason_code, String(now), ...refs].join('|'));
    return {
      magic: 'HQPROP1', prop_id: h.slice(0, 32), compiler_ver: COMPILER_VER, rules_ver: rules.rules_ver,
      device_id: ref(evidence.gateway), target, action: rule.action, scope: rule.scope, ttl_s: rule.ttl_s,
      confidence: rule.confidence, evidence: refs, reason_code: rule.reason_code,
      expires_at: now + rules.proposal_validity_s, nonce: h.slice(32, 64), issued_at: now, revokes: '',
    };
  }
  return null; // classifier-only or DNA-only evidence never yields an action
}

/** Canonical HQPROP1 text (unsigned; doc 57 §2). */
export function encode(p: Proposal): string {
  return FIELDS.map((k) => {
    const raw = p[k];
    const v = Array.isArray(raw) ? raw.join(',') : String(raw);
    if (!SAFE.test(v.replaceAll(',', '').replaceAll('+', ''))) throw new Error(`non-canonical value in ${k}`);
    return `${k}=${v}`;
  }).join('\n') + '\n';
}

// ---- the device side (doc 57) ----

export const CLASSES = ['allowlisted', 'observe', 'ratelimit', 'ratelimit_enforced', 'framedrop', 'quarantine', 'unknown'];
const CONFIRMED = new Set(['quarantine', 'framedrop']);
const CLASS_RE = /\((?:DROP|PASS), ([a-z_]+)\)$/;
const IPV4 = /^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}$/;
const MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;
export const REASON_MAX = 64;
export const OWNER_TTLS = [900, 60];

export interface DetRow { id?: unknown; ts?: unknown; category?: unknown; rule_msg?: unknown; src_ip?: unknown }
export interface DevRow { ip?: unknown; mac?: unknown }

/** The verdict class the kernel appended to rule_msg, "<msg> (<DROP|PASS>, <class>)"; "unknown" otherwise. */
export function detClass(ruleMsg: unknown): string {
  const m = CLASS_RE.exec(String(ruleMsg ?? ''));
  return m && CLASSES.includes(m[1]) ? m[1] : 'unknown';
}

const str = (x: unknown) => (x === null || x === undefined || x === false || x === 0 || x === '' ? '' : String(x));

export function evidenceFromDevice(detections: DetRow[], devices: DevRow[], gateway: string) {
  const macs = new Map<string, string>();
  for (const d of devices ?? []) {
    const ip = str(d.ip), mac = str(d.mac).toLowerCase();
    if (IPV4.test(ip) && MAC.test(mac)) macs.set(ip, mac);
  }
  const out = new Map<string, Evidence>();
  const newest = new Map<string, number>();
  for (const x of detections ?? []) {
    const src = str(x.src_ip);
    if (!IPV4.test(src)) continue;
    let e = out.get(src);
    if (!e) {
      e = { gateway, l0: [], cls: null, dna: {}, target: macs.has(src) ? { kind: 'device', id: macs.get(src)! } : { kind: 'ip', id: src } };
      out.set(src, e);
    }
    e.l0.push({ category: str(x.category), confirmed: CONFIRMED.has(detClass(x.rule_msg)), incident: str(x.id) });
    const ts = /^([0-9]{1,12})(\.[0-9]{1,6})?$/.exec(str(x.ts)); // the device's "<s>.<ms>"; anything else counts as 0
    newest.set(src, Math.max(newest.get(src) ?? 0, ts ? Number(ts[1]) : 0));
  }
  return { evidence: out, inventory: new Set(macs.values()), newest };
}

/** One proposal (or none) per source; issued_at = the newest evidence's time (same evidence, same proposal). */
export function proposalsFromDevice(detections: DetRow[], devices: DevRow[], gateway: string, rules: Rules = RULES_V2): Map<string, Proposal> {
  const { evidence, inventory, newest } = evidenceFromDevice(detections, devices, gateway);
  const res = new Map<string, Proposal>();
  for (const src of [...evidence.keys()].sort(byCodePoint)) {
    const p = compile(evidence.get(src)!, rules, inventory, newest.get(src)!);
    if (p) res.set(src, p);
  }
  return res;
}

/** (ADR 0053 kind, target) for POST /api/actions — only the session actions the device has today. */
export function actionFor(p: Proposal): { kind: 'hold_ip' | 'isolate'; target: string } {
  const i = p.target.indexOf(':');
  const kind = p.target.slice(0, i), rest = p.target.slice(i + 1);
  if (p.action === 'hold_ip' && kind === 'ip') return { kind: 'hold_ip', target: rest.split('@')[0] };
  if (p.action === 'isolate_device' && kind === 'device' && MAC.test(rest)) return { kind: 'isolate', target: rest };
  throw new Error(`no device action for ${p.action} on ${p.target}`);
}

/** The audit reason: 'hqprop1 <id12> r<rules_ver> <reason_code>', at most REASON_MAX bytes. */
export function provenance(p: Proposal): string {
  const r = `hqprop1 ${p.prop_id.slice(0, 12)} r${p.rules_ver} ${p.reason_code}`;
  if (r.length > REASON_MAX) throw new Error('provenance longer than the audit reason');
  return r;
}

/** What the owner's approval sends, or throws: expired, or a TTL longer than the rule's / under 60 s. */
export function approval(p: Proposal, ttlS: number, now: number): { kind: string; target: string; ttl: string; reason: string } {
  if (now > p.expires_at) throw new Error('proposal expired');
  if (!(SESSION_TTL[0] <= ttlS && ttlS <= p.ttl_s)) throw new Error(`ttl must be 60 s .. the rule's ${p.ttl_s} s`);
  const a = actionFor(p);
  return { kind: a.kind, target: a.target, ttl: String(ttlS), reason: provenance(p) };
}

/** The TTL choices offered to the owner: the rule's own, then shorter ones only. */
export function ttlChoices(p: Proposal): number[] {
  return [p.ttl_s, ...OWNER_TTLS.filter((t) => t < p.ttl_s)];
}
