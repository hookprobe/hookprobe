// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/** timing — small helpers for answers that come too often, too late, or with nothing new. */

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

/** Reads again until the device has answered once. Until then a page must not say "none" or "0": only the device can know that. */
export function untilAnswered(read: () => Promise<unknown>, known: () => boolean, ms = 10_000): void {
  void read().then(() => { if (!known()) setTimeout(() => untilAnswered(read, known, ms), ms); });
}

/** Whether `named` holds an item that `held` does not. For a stream that names its newest items with every event,
 *  new or not: only an unknown one is a reason to read the list again. The time belongs to the name, because a device
 *  that restarts numbers its records afresh. */
export function namesNew(held: readonly { id: string; ts: number }[], named: readonly { id: string; ts: number }[]): boolean {
  const have = new Set(held.map((d) => `${d.id}@${d.ts}`));
  return named.some((d) => !have.has(`${d.id}@${d.ts}`));
}

/** For a loader that can be asked again before it has answered: `const mine = newest()` before the request, and
 *  `if (!mine()) return` after it. An answer that is not the newest any more must not be shown. */
export function newestOnly(): () => () => boolean {
  let n = 0;
  return () => { const my = ++n; return () => my === n; };
}

/** Before 2020 = the device clock is not set yet (heqk counts from boot until NTP syncs). */
const UNSYNCED_BEFORE = 1577836800;
export const isUnsynced = (ts: number) => ts < UNSYNCED_BEFORE;
