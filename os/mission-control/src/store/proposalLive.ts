/**
 * proposalLive — Neuro M8 (doc 57): feeds the deterministic compiler (store/proposal.ts) with the device's own
 * rows and sends an approved proposal through the existing ADR 0053 action path. The kernel stays the authority:
 * it checks Origin, CSRF, sequence, the TTL bounds and the management floor, applies, audits and expires.
 */
import { createSignal } from 'solid-js';
import { fetchJson, type DetectionsResponse, type DevicesResponse } from './api';
import { ISOLATE_MEANS, actionsView, refreshActions, refusal, runAction } from './actions';
import { approve } from './approve';
import { proposalsFromDevice, approval, actionFor, type Proposal } from './proposal.ts';

export const [proposals, setProposals] = createSignal<Map<string, Proposal>>(new Map());
/** Proposals approved from this page (doc 29 §6 anti-replay, UI side; the kernel's per-session sequence guards the
 *  transport). An approved proposal is not offered again, even after its action has expired. */
export const [approvedIds, setApprovedIds] = createSignal<Set<string>>(new Set());
export const [proposalStatus, setProposalStatus] = createSignal<'loading' | 'live' | 'error'>('loading');

interface ConfigEnvelope { envelope?: { device_id?: string } }

/** Re-read detections, devices and the device id, then recompute every proposal (pure, same evidence = same id). */
export async function refreshProposals(): Promise<void> {
  try {
    const [d, v, c] = await Promise.all([
      fetchJson<DetectionsResponse>('/api/detections?limit=500'),
      fetchJson<DevicesResponse>('/api/devices?limit=256').catch(() => ({ count: 0, devices: [] })),
      fetchJson<ConfigEnvelope>('/api/config').catch(() => ({} as ConfigEnvelope)),
    ]);
    const gw = /^[0-9a-f]{32}$/.test(c.envelope?.device_id ?? '') ? c.envelope!.device_id! : 'device';
    setProposals(proposalsFromDevice(d.detections ?? [], v.devices ?? [], gw));
    setProposalStatus('live');
    void refreshActions();
  } catch {
    setProposalStatus('error');
  }
}

/** The active device action this proposal would create, if one already runs (then there is nothing to approve). */
export function activeFor(p: Proposal) {
  const a = actionFor(p);
  return actionsView()?.active.find((x) => x.kind === a.kind && x.target === a.target) ?? null;
}

/** Owner approval: checks expiry and TTL here, asks once (the owner key again for isolate, ADR 0053 S5), sends. */
export async function approveProposal(p: Proposal, ttlS: number): Promise<string> {
  if (approvedIds().has(p.prop_id)) return 'Not sent: this proposal was already approved.';
  let body;
  try {
    body = approval(p, ttlS, Math.floor(Date.now() / 1000));
  } catch (e) {
    return `Not sent: ${e instanceof Error ? e.message : String(e)}.`;
  }
  const isolate = body.kind === 'isolate';
  const what = isolate ? `Isolate ${body.target}` : `Hold ${body.target}`;
  const mins = Math.round(ttlS / 60);
  const a = await approve({
    title: `${what} for ${mins} min?`,
    body: `Proposed by the device's rule table (rules ${p.rules_ver}, ${p.reason_code}). It ends by itself after ${mins} min and can be ended sooner. ${isolate ? ISOLATE_MEANS : ''}Recorded in the audit log as "${body.reason}".`,
    confirm: isolate ? 'Isolate' : 'Hold',
    ...(isolate ? { key: {} } : {}),
  });
  if (!a) return 'Cancelled.';
  const r = await runAction(body.kind as 'hold_ip' | 'isolate', body.target, ttlS, body.reason, isolate ? a.key : undefined);
  if (r.ok) setApprovedIds(new Set([...approvedIds(), p.prop_id]));
  return r.ok ? `Done: it ends by itself in ${mins} min.` : refusal(r);
}
