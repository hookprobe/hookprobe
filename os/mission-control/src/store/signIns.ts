// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * signIns — who signed in, from where, and what they did (`GET /api/graph/access`, ADR 0089 Amendment A5),
 * turned into plain sentences.
 *
 * The answer is read defensively: a field that is missing or off its list is left out, never guessed. A place
 * the device no longer knows is said to be unknown. It is a view of the last 7 days, never the lasting record.
 *
 * Shown only where `/api/capabilities` states `graph_access` (a build with the route).
 */
export const ACCESS_CAP = 'graph_access';

/** Times are wall-clock seconds, or 0 when the device had no clock. */
export interface Place { address: string; device: string; local: boolean; last: number }
export interface Act { action: string; target: string; allowed: boolean; count: number; last: number }
export interface SignIn { session: string; user: string; at: number; ended: boolean; from: Place[]; did: Act[] }
export interface Refusal { address: string; device: string; count: number; last: number }
export interface SignInView { sessions: SignIn[]; refused: Refusal[]; detections: number; complete: boolean }

const obj = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' ? (v as Record<string, unknown>) : {});
const arr = (v: unknown): Record<string, unknown>[] => (Array.isArray(v) ? v.map(obj) : []);
const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0);
const ADDR = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
export const isAddress = (v: unknown): v is string => typeof v === 'string' && ADDR.test(v);
const address = (v: unknown): string => (isAddress(v) ? v : '');
/** A host name is chosen by the device that gave it: printable characters only, and short. */
const device = (v: unknown): string => (typeof v === 'string' ? v.replace(/[^\x20-\x7e]/g, '').trim().slice(0, 63) : '');

const ACTIONS: Record<string, string> = {
  acknowledge: 'Acknowledged', block: 'Blocked', isolate: 'Isolated', allow: 'Allowed', pause: 'Paused filtering for', revoke: 'Ended an action on',
  rule: 'Changed a rule', setting: 'Changed a setting', update: 'Uploaded an update', user: 'Changed a user', role: 'Changed a role', key: 'Changed a key',
  end_session: 'Ended a session', restart: 'Restarted the device', factory_reset: 'Factory reset', other: 'Another action',
};
/** Actions whose sentence needs what they were done to. */
const ON = new Set(['acknowledge', 'block', 'isolate', 'allow', 'pause', 'revoke']);

function target(v: unknown): string {
  if (isAddress(v)) return v;
  const inc = typeof v === 'string' && v.startsWith('inc:heqk:') ? v.slice(9) : '';
  return isAddress(inc) ? `the incident of ${inc}` : '';
}

export function parseSignIns(raw: unknown): SignInView | null {
  const r = obj(raw);
  if (!Array.isArray(r.sessions)) return null;
  const sessions: SignIn[] = [];
  for (const s of arr(r.sessions)) {
    if (typeof s.session !== 'string' || !/^[0-9a-f]{8}$/.test(s.session)) continue;
    const t = (v: unknown) => (s.clock === true ? num(v) : 0);
    sessions.push({
      session: s.session,
      user: s.user === 'owner' ? 'Owner' : typeof s.user === 'string' && /^user-\d{1,10}$/.test(s.user) ? `User ${s.user.slice(5)}` : 'Unknown user',
      at: t(s.at), ended: s.ended === true,
      from: arr(s.from).map((p) => ({ address: address(p.address), device: device(p.device), local: p.local === true, last: t(p.last) })),
      // `graphaccess.rs` writes "done" or "refused"; "no_right" is the word that was agreed first
      did: arr(s.did).filter((d) => d.result === 'done' || d.result === 'refused' || d.result === 'no_right').map((d) => ({
        action: typeof d.action === 'string' && Object.hasOwn(ACTIONS, d.action) ? d.action : 'other',
        target: target(d.target), allowed: d.result === 'done', count: Math.max(1, num(d.count)), last: t(d.last),
      })),
    });
  }
  const refused = arr(r.refused).filter((x) => num(x.count) > 0)
    .map((x) => ({ address: address(x.address), device: device(x.device), count: num(x.count), last: x.clock === true ? num(x.last) : 0 }));
  const detections = Array.isArray(r.detections) ? r.detections.filter((d) => typeof d === 'string' && /^det:heqk:\d{1,15}$/.test(d)).length : 0;
  return { sessions, refused, detections, complete: r.complete === true };
}

/** "Kitchen tablet (192.168.1.20)" · "198.51.100.7, outside this network" · "a place this device no longer knows". */
export function placeText(p: { address: string; device: string; local?: boolean }): string {
  if (!p.address) return p.device || 'a place this device no longer knows';
  if (p.local === false) return `${p.address}, outside this network`;
  return p.device ? `${p.device} (${p.address})` : p.address;
}

export function actText(a: Act): string {
  const what = ON.has(a.action) ? `${ACTIONS[a.action]} ${a.target || 'something no longer known'}` : ACTIONS[a.action];
  const said = a.allowed ? what : `Refused: ${what.charAt(0).toLowerCase()}${what.slice(1)}`;
  return a.count > 1 ? `${said}, ${a.count} times` : said;
}

export function refusalText(r: Refusal): string {
  return `${r.count === 1 ? 'One refused sign-in' : `${r.count} refused sign-ins`} from ${placeText(r)}`;
}

/** A session seen in more than one place: an ordinary address change, or somebody else with its cookie. */
export const movedText = (s: SignIn): string =>
  s.from.length > 1 ? `Used from ${s.from.length} places. A device that changed its address does this too. If you do not know one of them, change the device password: that ends every session.` : '';

/** The route for a device (an address) or, without one, for the latest sessions. */
export const signInsPath = (addr: string): string => (isAddress(addr) ? `/api/graph/access?device=${addr}` : '/api/graph/access');
/** The page that asks about one device. */
export const signInsHref = (addr: string): string => `/admin/identity/?device=${encodeURIComponent(addr)}#identity`;
