/**
 * packUpload — ADR 0056 signed-pack upload to heqk (`/api/upload/*`).
 *
 *   begin    type + size + sha256 + owner key       (re-authentication)
 *   chunk    raw bytes in order, ?id=&off=           (bound to the upload id, session and offset)
 *   finish   the device checks the digest, the pack's own signature and anti-rollback
 *   activate owner key again; A/B artifact store + live reload, rolled back if refused
 *
 * The file is the CONTAINER the operator built offline: `cat X.SIG X.TXT`. Nothing here is trusted;
 * the operator signature verified on the device is the authority.
 */
import { createSignal } from 'solid-js';
import { fetchJson } from './api';
import { NoAnswer, post, whyFailed } from './actions';
import { postSigned, MSG, TYPE_CODE } from './envelope';
import { sha256Pure } from './sha256';
import { imageProblem } from './osImage';
import type { SystemView } from './system';
import { refusedText } from './refused';

export interface PackSlot { type: string; cap: number; generation: number; source: 'store' | 'boot'; applies?: 'now' | 'next_boot';
  /** The verified generation a rollback would return to (GET /api/upload, kernel PR #1047; null = nothing to roll back to). */
  rollback_to?: number | null }
export interface UploadEvent { ms: number; session: string; step: string; type: string; ok: boolean; generation: number; why: string }
export interface UploadView { store: boolean; chunk_max: number; types: PackSlot[]; in_flight: null | { id: string; type: string; size: number; received: number; verified: boolean; type_code?: number; generation?: number; digest?: string }; recent: UploadEvent[];
  /** Owner-journal artifact records (kernel #1047): result ok | refused | unknown, detail as the device wrote it. */
  activations?: { seq: number; ms: number; type: string; result: string; detail: string }[] }

export const [uploadView, setUploadView] = createSignal<UploadView | null>(null);
export async function refreshUploads(): Promise<void> {
  try { setUploadView(await fetchJson<UploadView>('/api/upload')); } catch { /* not a heqk device */ }
}

export const PACK_LABEL: Record<string, string> = {
  shield_block: 'Shield block list (BLOCK.TXT)', shield_allow: 'Shield allow list (ALLOW.TXT)', ioc: 'Threat-intel pack (IOC.TXT)',
  rules: 'Signed rule pack (RULES.BIN)', oui: 'Vendor list (OUI.TXT)', devices: 'Device policy (DEVICES.TXT)',
  wan: 'Internet settings (WAN.TXT)', wifi: 'Wi-Fi settings (WIFI.TXT)', policy: 'Firewall policy (POLICY.TXT)',
  os_image: 'OS image (signed boot image; the device restarts by itself)',
};
/** Types whose rollback changes how the device connects. */
export const CONNECTIVITY = new Set(['wan', 'wifi', 'policy']);

// ── SHA-256: Web Crypto when the page is a secure context, else a small pure implementation
// (a device is reachable over plain HTTP before its TLS certificate is provisioned).
export async function sha256Hex(data: Uint8Array): Promise<string> {
  const d = globalThis.crypto?.subtle ? new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(data))) : sha256Pure(data);
  return [...d].map((x) => x.toString(16).padStart(2, '0')).join('');
}

export type UploadStep = 'begin' | 'upload' | 'verify' | 'activate' | 'done';
interface Resp { ok: boolean; refused?: string; id?: string; chunk_max?: number; received?: number; generation?: number; active_generation?: number; staged?: boolean; activated?: boolean; applies?: 'live' | 'next_boot' | 'now'; window_s?: number; journal_seq?: number; live?: boolean; needs_confirm?: boolean }
export interface UploadResult { text: string; staged: boolean; generation: number; live?: boolean; needsConfirm?: boolean }

async function session(): Promise<{ csrf: string }> {
  return fetchJson<{ csrf: string }>('/api/session');
}

/** The upload this browser opened and has not seen the end of. The device takes one at a time and frees a forgotten one only
 *  after ten minutes, so it is ended as soon as the device answers again. Without an id, the answer to `begin` was lost. */
let open: { id?: string; type: string; size: number } | null = null;

async function endOpen(): Promise<void> {
  if (!open) return;
  const f = (await fetchJson<UploadView>('/api/upload')).in_flight;
  if (f && (open.id ? f.id === open.id : f.type === open.type && f.size === open.size && f.received === 0)) await post('/api/upload/abort', { id: f.id });
  open = null;
}

/** Run the whole flow; `progress` reports the step and the bytes sent. Throws with the device's refusal. */
export async function uploadPack(type: string, file: File, askKey: () => Promise<string | null> | string | null, progress: (s: UploadStep, sent: number) => void): Promise<UploadResult> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (type === 'os_image') {
    const why = await imageProblem(bytes, (await fetchJson<SystemView>('/api/system').catch(() => null))?.boot_loader, sha256Hex);
    if (why) throw new Error(why);
  }
  const sha = await sha256Hex(bytes);
  const key = await askKey();
  if (!key) throw new Error('Cancelled.');
  progress('begin', 0);
  await endOpen().catch((e) => { throw new Error(whyFailed(e)); });
  open = { type, size: bytes.length };
  let activating = false;
  try {
    return await send(type, bytes, sha, key, progress, () => { activating = true; });
  } catch (e) {
    await endOpen().catch(() => undefined);
    if (activating || !(e instanceof NoAnswer)) throw e;
    throw new Error('The connection dropped while the file was being sent. Nothing changed; try again.');
  }
}

async function send(type: string, bytes: Uint8Array, sha: string, key: string, progress: (s: UploadStep, sent: number) => void, activating: () => void): Promise<UploadResult> {
  const b = await post<Resp>('/api/upload/begin', { type, size: String(bytes.length), sha256: sha, owner_key: key });
  if (!b.ok || !b.id) { open = null; throw new Error(refusedText(b.refused)); }
  open!.id = b.id;
  const max = b.chunk_max ?? 16384;
  const { csrf } = await session();
  for (let off = 0; off < bytes.length; off += max) {
    progress('upload', off);
    const r = await fetch(`/api/upload/chunk?id=${b.id}&off=${off}`, { method: 'POST', credentials: 'same-origin', headers: { 'X-HQ-CSRF': csrf, 'content-type': 'application/octet-stream' }, body: bytes.slice(off, off + max) }).catch(() => { throw new NoAnswer(); });
    const j = (await r.json().catch(() => ({ ok: false, refused: `HTTP ${r.status}` }))) as Resp;
    if (!j.ok) throw new Error(refusedText(j.refused, 'Refused while uploading'));
  }
  progress('verify', bytes.length);
  const f = await post<Resp>('/api/upload/finish', { id: b.id });
  if (!f.ok) throw new Error(`The device did not accept the pack: ${f.refused}`);
  // R6 = D: activation is authorised by an HQMGMT1 envelope (msg 23) bound to exactly what the device verified —
  // its type code, staged generation and staged digest (GET /api/upload → in_flight). The browser checks that digest
  // against its own SHA-256 of the same bytes (everything after the 512-byte signature) before it signs.
  progress('activate', bytes.length);
  await refreshUploads();
  const fl = uploadView()?.in_flight;
  if (!fl || fl.id !== b.id || !fl.verified || fl.type_code === undefined || fl.generation === undefined || !fl.digest) {
    throw new Error('The device did not report what it verified, so this browser cannot sign the activation. Nothing changed.');
  }
  if (type !== 'os_image' && (await sha256Hex(bytes.subarray(512))) !== fl.digest.toLowerCase()) {
    throw new Error('The device verified different bytes from the file in this browser. Nothing was activated.');
  }
  activating();
  const a = await postSigned<Resp>('/api/upload/activate', { id: b.id }, { msg: MSG.UPLOAD_ACTIVATE, arg: BigInt(fl.type_code), generation: fl.generation, digest: fl.digest });
  if (!a.ok) throw new Error(`Activation refused (the previous pack stays active): ${a.refused}`);
  open = null;
  progress('done', bytes.length);
  await refreshUploads();
  // `staged` comes from the device: next-boot types (wan / wifi / policy) only take effect at the next restart.
  const staged = a.staged ?? uploadView()?.types.find((t) => t.type === type)?.applies === 'next_boot';
  // `live` (ADR 0059 step 3): a configuration bundle the device applied at once and is now trying.
  // the device says "applies":"live" (http.rs activate; there is no boolean `live` field — the UI read one and treated every
  // live apply on metal as staged, so the Wi-Fi sheet hid Keep and an unconfirmed change rolled back: metal MB28b)
  if (a.live || a.applies === 'live') return { staged: false, live: true, needsConfirm: !!a.needs_confirm, generation: a.generation ?? 0, text: `Generation ${a.generation} verified and applied live. It is on trial now: ${a.needs_confirm ? 'press Keep within the window, or it switches back by itself.' : 'the device keeps it once the internet works, or switches back by itself.'}` };
  // an OS image needs no restart by hand, and must not get one while it is written: the device restarts two seconds after that (`upload.rs`, TRIAL_REBOOT)
  if (type === 'os_image') return { staged: false, generation: a.generation ?? 0, text: `Generation ${a.generation} verified. The device writes it now and then restarts by itself to try it. Do not switch it off. If the new one does not start well, the old one comes back.` };
  return { staged, generation: a.generation ?? 0, text: staged ? `Generation ${a.generation} verified and staged: it takes effect at the next restart.` : `Generation ${a.generation} verified and applied now.` };
}

/** Roll a pack back to the other A/B half (re-verified by the device). Throws with the device's refusal. */
export async function rollbackPack(type: string, target: number | null | undefined): Promise<UploadResult> {
  // R6 = D: msg 24 binds the type code and the generation it rolls back TO. That target must come from the device
  // (a guessed one is refused and consumes a sequence number), so without it the rollback is not offered.
  if (typeof target !== 'number' || !(type in TYPE_CODE)) throw new Error('This device does not report which generation a rollback would return to yet, so it cannot be signed. Nothing changed.');
  const a = await postSigned<Resp>('/api/upload/rollback', { type }, { msg: MSG.UPLOAD_ROLLBACK, arg: BigInt(TYPE_CODE[type]), generation: target });
  await refreshUploads();
  if (!a.ok) throw new Error(`Rollback refused: ${a.refused}`);
  const staged = !!a.staged;
  return { staged, generation: a.generation ?? 0, text: staged ? `Rolled back to generation ${a.generation}: it takes effect at the next restart.` : `Rolled back to generation ${a.generation}, applied now.` };
}
