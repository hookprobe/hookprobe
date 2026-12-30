// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/** One CSV cell. A spreadsheet runs a cell that starts with = + - @ (or a tab or carriage return) as a formula, and some of
 *  these texts are names that devices choose themselves: an apostrophe in front makes it plain text. */
export function csvCell(v: string): string {
  const s = /^[=+\-@\t\r]/.test(v) ? `'${v}` : v;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
