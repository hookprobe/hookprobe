// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * journeyLayout — where the boxes and arrows of a journey stand. Pure: same input, same picture.
 * Boxes run left to right (`row`) or top to bottom (`column`, phones); arrows turn at right angles (DESIGN.md, Diagrams).
 */
import type { ShownNode, Step } from './journey.ts';

export interface Box { x: number; y: number; w: number; h: number }
/** `d` = the line, `tip` = the arrow head, `hit` = the label's place and the area that selects the step. */
export interface Wire { d: string; tip: string; hit: Box }
export interface Picture { boxes: Record<string, Box>; wires: Record<string, Wire>; width: number; height: number }
export type Dir = 'row' | 'column';

/**
 * Box, gap between boxes, gap between lanes, the room for an answer running back, and the edge along and across the path;
 * in px, per direction. In a row six boxes, a device's usual journey, fit a 1440 px screen at full size.
 */
const SIZE = {
  row:    { along: 120, across: 88, gap: 76, lane: 48, back: 56, pad: 16, side: 12 },
  column: { along: 88, across: 248, gap: 64, lane: 12, back: 88, pad: 6, side: 6 },
};
const TIP = 7;

export function layout(nodes: ShownNode[], steps: Step[], dir: Dir): Picture {
  const S = { ...SIZE[dir] };
  const idx = new Map(nodes.map((n, i) => [n.id, i]));
  const lanes = nodes.reduce((m, n) => Math.max(m, n.lane ?? 0), 0) + 1;
  // On a phone a second path stands beside the first in a narrower box, so both fit the screen.
  const narrow = dir === 'column' && lanes > 1;
  const wide = (lane: number) => (narrow ? (lane ? 92 : 148) : S.across);

  // Rank = the longest way there, over steps that run forward. The node order is the path order, so one pass is enough.
  const rank = new Map(nodes.map((n) => [n.id, 0]));
  const fwd = steps.filter((s) => idx.has(s.from) && idx.has(s.to) && idx.get(s.to)! > idx.get(s.from)!);
  for (const n of nodes) for (const s of fwd) if (s.to === n.id) rank.set(n.id, Math.max(rank.get(n.id)!, rank.get(s.from)! + 1));

  // (m, c) = along the path, across it. `P` turns that into x and y.
  const row = dir === 'row';
  const P = (m: number, c: number) => (row ? `${m} ${c}` : `${c} ${m}`);
  const at = (m: number, c: number, along: number, across: number): Box => (row ? { x: m, y: c, w: along, h: across } : { x: c, y: m, w: across, h: along });
  const mOf = (id: string) => S.side + rank.get(id)! * (S.along + S.gap);
  const laneOf = (id: string) => nodes[idx.get(id)!].lane ?? 0;
  const laneAt = (lane: number) => { let c = S.pad; for (let i = 0; i < lane; i++) c += wide(i) + S.lane; return c; };
  const cOf = (id: string) => laneAt(laneOf(id));
  const acrossOf = (id: string) => wide(laneOf(id));
  const tip = (m: number, c: number, dm: number, dc: number) =>
    `M${P(m, c)}L${P(m - dm * TIP - dc * TIP * 0.7, c - dc * TIP - dm * TIP * 0.7)}L${P(m - dm * TIP + dc * TIP * 0.7, c - dc * TIP + dm * TIP * 0.7)}Z`;

  const boxes: Record<string, Box> = {};
  for (const n of nodes) boxes[n.id] = at(mOf(n.id), cOf(n.id), S.along, acrossOf(n.id));

  const wires: Record<string, Wire> = {};
  const crossEnd = laneAt(lanes) - S.lane;
  let returns = 0;
  for (const s of steps) {
    if (!idx.has(s.from) || !idx.has(s.to)) continue;
    const m1 = mOf(s.from), c1 = cOf(s.from) + acrossOf(s.from) / 2, m2 = mOf(s.to), c2 = cOf(s.to) + acrossOf(s.to) / 2;
    if (m2 <= m1) {                                                    // an answer: around the far side of the boxes
      const c = crossEnd + S.back / 2 + returns * 14;
      returns += 1;
      const a = m1 + S.along / 2, b = m2 + S.along / 2;
      const ca = cOf(s.from) + acrossOf(s.from), cb = cOf(s.to) + acrossOf(s.to);
      wires[s.id] = { d: `M${P(a, ca)}L${P(a, c)}L${P(b, c)}L${P(b, cb + TIP)}`, tip: tip(b, cb, 0, -1),
        hit: row ? { x: (a + b) / 2 - 60, y: c - 22, w: 120, h: 44 } : { x: c - 44, y: (a + b) / 2 - 22, w: 88, h: 44 } };
      continue;
    }
    const a = m1 + S.along, leaves = laneOf(s.to) > laneOf(s.from);
    // Where a line to another lane turns: half way, or on a phone close to a box, clear of the main path's label.
    const mid = row ? m2 - S.gap / 2 : leaves ? a + 8 : m2 - TIP - 3;
    const line = c1 === c2 && m2 - a <= S.gap + 1 ? `M${P(a, c1)}L${P(m2 - TIP, c2)}`
      : c1 === c2 ? `M${P(m1 + S.along / 2, cOf(s.from))}L${P(m1 + S.along / 2, S.pad / 2)}L${P(m2 + S.along / 2, S.pad / 2)}L${P(m2 + S.along / 2, cOf(s.to) - TIP)}`
      : `M${P(a, c1)}L${P(mid, c1)}L${P(mid, c2)}L${P(m2 - TIP, c2)}`;
    const over = c1 === c2 && m2 - a > S.gap + 1;
    const laneStep = c1 !== c2;
    wires[s.id] = {
      d: line, tip: over ? tip(m2 + S.along / 2, cOf(s.to), 0, 1) : tip(m2, c2, 1, 0),
      hit: laneStep
        ? (row ? { x: mid - 44, y: (c1 + c2) / 2 - 22, w: 88, h: 44 } : at(m2 - S.gap / 2 - 22, cOf(leaves ? s.to : s.from), 44, acrossOf(leaves ? s.to : s.from)))
        : at(m2 - S.gap, cOf(s.to), S.gap, acrossOf(s.to)),
    };
  }

  const far = Math.max(0, ...[...rank.values()]);
  const m = S.side * 2 + (far + 1) * S.along + far * S.gap;
  const c = crossEnd + S.pad + (returns ? S.back + (returns - 1) * 14 : 0);
  return { boxes, wires, width: row ? m : c, height: row ? c : m };
}
