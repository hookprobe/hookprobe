// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * graphWalk — follow the device's evidence graph through ONE chosen item at a time (docs/design/follow-the-packet.md, 3.4).
 *
 * The shipping route `GET /api/evidence/graph?node=` answers with the links around one address or rule. The operator goes
 * on from there: address → a rule → another address that rule fired on. Never by itself: what many devices share joins
 * everything, so a walk that runs on alone shows the whole network or an arbitrary piece of it (ADR 0089 A6.3b).
 * Every link shown is one the device wrote. This file joins nothing, and gives no class: the route does not state one.
 *
 * One request for each choice, bounded in depth and size; a limit that is reached is said. No Solid, no fetch.
 */
import type { EvidenceGraphResponse } from './api';

/** `truncated`: the device's own word on whether it cut a list (asked for as K6 of the kernel request). An answer without it does not say. */
export type Answer = Pick<EvidenceGraphResponse, 'nodes' | 'edges'> & { truncated?: unknown };
export interface Link { src: string; type: string; dst: string }
/** The device's words for a link. The links come from detections, stopped traffic included, so none of these says that something arrived. */
export const RELATION: Record<string, string> = { has_address: 'has address', connected_to: 'sent traffic to', detected_on: 'fired on' };
/** One item that was opened, and the links its answer added. */
export interface Opened {
  id: string; links: Link[];
  /** A list was cut, or may have been: see `told`. */
  full: boolean;
  /** The device said itself whether it cut a list. False: it did not say, and `full` is the page's reading of the lengths. */
  told: boolean;
}
export interface Walk {
  start: string;
  /** Every item seen so far, with its links away from the start. */
  hops: ReadonlyMap<string, number>;
  labels: ReadonlyMap<string, string>;
  opened: Opened[];
  /** The item the device did not answer for, until it does. */
  failed: string | null;
  /** The limit on items left something out. */
  cut: boolean;
}

/** Links away from the start; items in one walk. */
export const WALK = { depth: 4, nodes: 96 };
/** What one answer of the device holds at most (mcstate.rs, path_parts and render_graph). It does not say when it cut. */
export const ANSWER_MAX = { rules: 8, targets: 8, sources: 16 };

/** The route knows addresses and rules. It answers a hardware address with that device's own links, which the address gives already. */
const canAsk = (id: string) => id.startsWith('ip:') || id.startsWith('rule:');
const key = (l: Link) => `${l.src}|${l.type}|${l.dst}`;

export const beginWalk = (start: string): Walk => ({ start, hops: new Map([[start, 0]]), labels: new Map(), opened: [], failed: null, cut: false });

/** What the operator can go on through: known, not opened yet, and near enough. */
export const openable = (w: Walk): string[] => [...w.hops].filter(([id, hop]) => canAsk(id) && hop < WALK.depth && !w.opened.some((o) => o.id === id)).map(([id]) => id);
/** Something is left that is too far away to be looked up. */
export const tooFar = (w: Walk): boolean => [...w.hops].some(([id, hop]) => canAsk(id) && hop >= WALK.depth);

/** Take in the answer for `id`: `null` = the device has nothing for it, 'failed' = it did not answer. */
export function takeAnswer(w: Walk, id: string, a: Answer | null | 'failed'): Walk {
  if (a === 'failed') return { ...w, failed: id };
  const hops = new Map(w.hops), labels = new Map(w.labels), links: Link[] = [];
  const have = new Set(w.opened.flatMap((o) => o.links).map(key));
  let cut = w.cut;
  for (const n of a?.nodes ?? []) if (n?.id && n.label) labels.set(n.id, n.label);
  const mine = (a?.edges ?? []).filter((e) => e?.src && e.dst && (e.src === id || e.dst === id));
  for (const e of mine) {
    const far = e.src === id ? e.dst : e.src;
    if (have.has(key(e))) continue;
    if (!hops.has(far)) {
      if (hops.size >= WALK.nodes) { cut = true; continue; }
      hops.set(far, (hops.get(id) ?? 0) + 1);
    }
    have.add(key(e));
    links.push({ src: e.src, type: e.type, dst: e.dst });
  }
  const count = (type: string, end: 'src' | 'dst') => mine.filter((e) => e.type === type && e[end] === id).length;
  // The device's own word goes first. Without it the page reads the lengths: an answer as long as it can be may have been cut.
  const told = typeof a?.truncated === 'boolean';
  const full = told ? a!.truncated === true
    : count('detected_on', 'dst') >= ANSWER_MAX.rules || count('connected_to', 'src') >= ANSWER_MAX.targets || count('detected_on', 'src') >= ANSWER_MAX.sources;
  return { ...w, hops, labels, opened: [...w.opened, { id, links, full, told }], failed: null, cut };
}
