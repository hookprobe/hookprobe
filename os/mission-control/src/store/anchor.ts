/**
 * anchor — who the device trusts for signed configuration (GET /api/anchor; ADR 0058 D3).
 *   vendor_key   the image's compiled operator key (verifies the factory boot files)
 *   owner_key    the owner's enrolled key: once set, WAN / WIFI / POLICY uploads must be signed by it
 *   can          "enroll" (no owner key yet) | "rotate" | "nothing" (locked)
 * Enroll and rotate are permanent: owner key re-authentication, plus a proof by the new key.
 */
import { createSignal } from 'solid-js';
import { fetchJson } from './api';
import { post } from './actions';
import { postSigned, MSG, fp8 } from './envelope';

export interface AnchorView {
  vendor_key: string | null; owner_key: string | null; owner_enrolled: boolean; owner_generation: number;
  config_files_verified_by: string; can: 'enroll' | 'rotate' | string;
  /** Newer images: whether the device refuses unsigned configuration, and the per-file generation floors. */
  /** 32 hex: binds a configuration bundle to this device (HQCFG1 flags bit0 + device_id). */
  /** null when the device has no identity (no SRK: QEMU, or OTP not available). */
  device_id?: string | null;
  /** What a change of the key is signed over: begins with "HQROT2" where an order can name the device (keyChange.ts). */
  rotate_message?: string;
  config_protected?: boolean; state?: 'protected' | 'CONFIG UNPROTECTED' | 'locked' | string;
  /** How the record of the trusted keys is kept. `locked`: it could not be read at this start, so the device takes nothing new. */
  trust_record?: { state: 'protected' | 'not protected' | 'locked' | string; why: string };
  /** wan / wifi as {current, floor}; policy as one number (its floor) on current images. */
  floors?: Partial<Record<'wan' | 'wifi' | 'policy', { current: number; floor: number } | number>>;
}
export const [anchorView, setAnchorView] = createSignal<AnchorView | null>(null);
/** Why the device is locked until it has restarted, in its own words, or null when it is not. */
export const lockedWhy = (): string | null => { const t = anchorView()?.trust_record; return t?.state === 'locked' ? t.why : null; };
/** 'absent' = this device does not serve /api/anchor (older image). */
export const [anchorState, setAnchorState] = createSignal<'unknown' | 'ok' | 'absent'>('unknown');

export async function refreshAnchor(): Promise<void> {
  try { setAnchorView(await fetchJson<AnchorView>('/api/anchor')); setAnchorState('ok'); }
  catch (e) { if (e instanceof Error && / HTTP 404$/.test(e.message)) setAnchorState('absent'); }
}

/** Asked after a rotation whose answer was lost: does the device trust this key now? null when it does not answer. */
export async function trusts(publicKey: string): Promise<boolean | null> {
  for (let i = 0; i < 5; i++) {
    try { return (await fetchJson<AnchorView>('/api/anchor')).owner_key === publicKey; }
    catch { await new Promise((r) => setTimeout(r, 2000)); }
  }
  return null;
}

type Res = { ok: boolean; refused?: string; note?: string; owner_generation?: number };
export async function enroll(f: { public_key: string; proof: string; owner_key: string }): Promise<Res> {
  const r = await post<Res>('/api/anchor/enroll', f); await refreshAnchor(); return r;
}
/** Rotate the owner key (ADR 0058 D3). Since R6 = D the request is authorised by an HQMGMT1 envelope (msg 33) signed
 *  with the CURRENT owner key: arg = fingerprint of the current key, generation = the rotation generation,
 *  digest = SHA-256 of the new public key. The owner token is not used. */
export async function rotate(f: { public_key: string; proof: string; generation: string; signature: string }, currentOwnerHex: string): Promise<Res> {
  const newDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', Uint8Array.from(f.public_key.match(/../g) ?? [], (x) => parseInt(x, 16))));
  const r = await postSigned<Res & { ok: boolean }>('/api/anchor/rotate', f, { msg: MSG.ANCHOR_ROTATE, arg: await fp8(currentOwnerHex), generation: BigInt(f.generation), digest: newDigest });
  await refreshAnchor(); return r;
}
