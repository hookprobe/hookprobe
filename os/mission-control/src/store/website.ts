// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * website — the public website that this machine shows beside Mission Control, and bringing the next one
 * (`/api/site`, kernel `siteapi.rs`; ADR 0097).
 *
 *   begin    size + generation + device password    (re-authentication)
 *   chunk    raw bytes, ?id=&off=                    (bound to the upload, the session and the offset; several at a time if the device says `ahead`)
 *   finish   the device checks the sums, both signatures and every page, and shows it without a restart
 *
 * The file is the signed package (`websiteFile.ts`). Nothing here is trusted: the signatures on the device decide. A device without `/api/site` shows nothing of this.
 */
import { createSignal } from 'solid-js';
import { fetchJson } from './api';
import { NoAnswer, post, whyFailed } from './actions';

export interface WebsiteView {
  available: boolean;
  most: number;
  shown: null | { generation: number; names: string[] };
  coming: null | { generation: number; checking: boolean; size?: number; received?: number };
  last: null | { generation: number; shown: boolean; why: string | null };
  /** TLS servers that answer visitors now, and how many visitors there is room for when all of them run. */
  servers?: { running: number; places: number };
}

export const [websiteView, setWebsiteView] = createSignal<WebsiteView | null>(null);
export async function refreshWebsite(): Promise<void> {
  try { setWebsiteView(await fetchJson<WebsiteView>('/api/site')); } catch { /* this device has no website, or did not answer: what was known stays */ }
}

export type SiteStep = 'upload' | 'check' | 'done';
/** Kept here and not in the page's section: the owner may look at another section while it runs. */
export const [siteStep, setSiteStep] = createSignal<SiteStep | null>(null);
/** How much of it the device has, in percent. */
export const [siteSent, setSiteSent] = createSignal(0);
export const [siteSaid, setSiteSaid] = createSignal<{ ok: boolean; text: string } | null>(null);

/** What is said as it stands; any other error is the connection's. */
class Told extends Error {}
interface Resp { ok: boolean; refused?: string; id?: string; chunk_max?: number; ahead?: number; received?: number }
const pause = (ms: number): Promise<void> => new Promise((r) => { setTimeout(r, ms); });
/** So often in a row the device may not answer before this gives up. */
const TRIES = 8;
/** So many pieces at a time: a browser has six connections to a device, the live stream (`openStream`) holds one, and one stays free for the pages. */
const LANES = 4;

/** Ask again while the device does not answer; any other failure is said at once. */
async function patient<T>(ask: () => Promise<T>): Promise<T> {
  for (let n = 1; ; n++) {
    try { return await ask(); } catch (e) {
      if (n >= TRIES || (e instanceof Error && / HTTP \d/.test(e.message))) throw e;
      await pause(1000);
    }
  }
}

async function send(b: Uint8Array, generation: bigint, key: string): Promise<void> {
  const begun = await post<Resp>('/api/site/begin', { size: String(b.length), generation: String(generation), owner_key: key });
  if (!begun.ok || !begun.id) throw new Told(begun.refused === 're-authentication failed' ? 'The device password is wrong. Nothing changed.' : `The device refused it: ${begun.refused}`);
  const most = begun.chunk_max ?? 2048;
  const { csrf } = await fetchJson<{ csrf: string }>('/api/session');
  // a device that does not say `ahead` takes one piece after the other
  const ahead = begun.ahead ?? 1;
  let next = 0, has = 0, over = false;
  const arrived = (n: number): void => { has = Math.max(has, n); setSiteSent(Math.floor((has / b.length) * 100)); };
  const piece = async (off: number): Promise<void> => {
    const part = b.slice(off, off + most);
    while (!over) {
      const r = await fetch(`/api/site/chunk?id=${begun.id}&off=${off}`, { method: 'POST', credentials: 'same-origin', headers: { 'X-HQ-CSRF': csrf, 'content-type': 'application/octet-stream' }, body: part }).catch(() => null);
      const j = r && (await r.json().catch(() => null)) as Resp | null;
      if (j?.ok && typeof j.received === 'number') return arrived(j.received);
      if (j && !j.ok) throw new Told(`The device refused it: ${j.refused}`);
      // no answer: the piece may have arrived or not, and the device knows how much it has
      const c = (await patient(() => fetchJson<WebsiteView>('/api/site'))).coming;
      if (!c || c.checking || c.size !== b.length || typeof c.received !== 'number') throw new Told('The device no longer has the part that was sent. Begin again.');
      arrived(c.received);
      if (off + part.length <= has) return;
      await pause(1000);
    }
  };
  const lane = async (): Promise<void> => {
    try {
      while (!over && next < b.length) {
        if (next >= has + ahead * most) { await pause(20); continue; } // one piece is late: the device keeps no more than `ahead` of the others
        const off = next;
        next += most;
        await piece(off);
      }
    } catch (e) { over = true; throw e; }
  };
  await Promise.all(Array.from({ length: Math.min(ahead, LANES) }, lane));
  setSiteSent(100);
  setSiteStep('check');
  for (let n = 1; ; n++) {
    try {
      const f = await post<Resp>('/api/site/finish', { id: begun.id });
      if (!f.ok) throw new Told(`The device refused it: ${f.refused}`);
      return;
    } catch (e) {
      if (!(e instanceof NoAnswer) || n >= TRIES) throw e;
    }
    // no answer: it began to check, or it never heard of it
    const c = (await patient(() => fetchJson<WebsiteView>('/api/site'))).coming;
    if (!c || c.checking) return;
    await pause(1000);
  }
}

/** Bring this package and wait for the device's own word. Everything ends in `siteSaid`. */
export async function bringWebsite(b: Uint8Array, generation: bigint, key: string): Promise<void> {
  setSiteSaid(null); setSiteSent(0); setSiteStep('upload');
  const stays = (): string => (websiteView()?.shown ? ' Visitors still see the website from before.' : '');
  try {
    await send(b, generation, key);
    let v = await patient(() => fetchJson<WebsiteView>('/api/site'));
    while (v.coming?.checking) { await pause(1000); v = await patient(() => fetchJson<WebsiteView>('/api/site')); }
    setWebsiteView(v);
    if (v.last?.generation !== Number(generation)) throw new Told('The device does not say how the check ended. Look at the generation above before you try again.');
    if (!v.last.shown) throw new Told(`The device did not accept it: ${v.last.why}.${stays()}`);
    setSiteStep('done');
    setSiteSaid({ ok: true, text: `Generation ${generation} is checked, and visitors see it now.` });
  } catch (e) {
    setSiteStep(null);
    setSiteSaid({ ok: false, text: e instanceof Told ? e.message : `${whyFailed(e).replace('Nothing was done: t', 'T')}${stays()}` });
    await refreshWebsite();
  }
}
