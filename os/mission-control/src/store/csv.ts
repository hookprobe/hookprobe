// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/** One CSV cell. A spreadsheet runs a cell that starts with = + - @ (or a tab or carriage return) as a formula, and some of
 *  these texts are names that devices choose themselves: an apostrophe in front makes it plain text. */
export function csvCell(v: string): string {
  const s = /^[=+\-@\t\r]/.test(v) ? `'${v}` : v;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** A whole CSV file, for `download`: the titles of the columns, then the rows. It begins with the UTF-8 mark, or Excel shows ș and ü
 *  in a name as two wrong letters. Every file that we save uses this, so the mark, which nobody can see, stands in one place. */
export const csvFile = (head: string[], rows: string[][]): string =>
  '\ufeff' + [head, ...rows].map((r) => r.map(csvCell).join(',')).join('\n') + '\n';
