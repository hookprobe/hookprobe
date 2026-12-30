// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/** timing — two small helpers for answers that come too often, or too late. */

/** Runs `f` at once, and then at most once every `ms`: calls in between become one more run at the end of the wait. */
export function atMostEvery(ms: number, f: () => void): () => void {
  let last = -Infinity;
  let waiting = false;
  return () => {
    if (waiting) return;
    const wait = last + ms - Date.now();
    if (wait <= 0) { last = Date.now(); f(); return; }
    waiting = true;
    setTimeout(() => { waiting = false; last = Date.now(); f(); }, wait);
  };
}

/** For a loader that can be asked again before it has answered: `const mine = newest()` before the request, and
 *  `if (!mine()) return` after it. An answer that is not the newest any more must not be shown. */
export function newestOnly(): () => () => boolean {
  let n = 0;
  return () => { const my = ++n; return () => my === n; };
}
