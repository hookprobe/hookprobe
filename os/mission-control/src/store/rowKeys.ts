// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * rowKeys — the rows of a list that is read again and again, each under a key of its own.
 *
 * A list drawn from the objects of a reading is drawn anew with the next one, and what the operator had in a row is
 * gone: the keyboard focus, a choice half made. Drawn by key, a row stays and only its text changes.
 */

/** Each row under its id, in the list's order. A second row with the same id gets `#1`, a third `#2`. */
export function byKey<T>(rows: readonly T[], idOf: (row: T) => string): Map<string, T> {
  const out = new Map<string, T>();
  for (const row of rows) {
    const id = idOf(row);
    let key = id;
    for (let n = 1; out.has(key); n++) key = `${id}#${n}`;
    out.set(key, row);
  }
  return out;
}

/** Whether the device wrote two values the same way. For a memo over something it writes anew with each answer. */
export const sameJson = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);
