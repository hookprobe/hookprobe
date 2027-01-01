// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/** websiteFile — what a browser can read from a signed website before it is sent: whether it is one, and its generation. */

/** Where the package starts in the file, and its two marks (`heqk_site::signed::PLACE`, `MAGIC`; `heqk_site::MAGIC`). */
const PLACE = 8192;
const HEADER = 64;
const marked = (b: Uint8Array, at: number, mark: string): boolean => [...mark].every((c, i) => b[at + i] === c.charCodeAt(0));

/** The generation that stands in a signed package, or why this file is none. The signature is the device's to check. */
export function readPackage(b: Uint8Array): { generation: bigint } | { why: string } {
  if (b.length < PLACE + HEADER || !marked(b, 0, 'HQPAGES1') || !marked(b, PLACE, 'HQSITE1\0')) return { why: 'This file is not a signed website.' };
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (v.getBigUint64(PLACE + 16, true) !== BigInt(b.length - PLACE)) return { why: 'This file is not complete. Copy it again.' };
  return { generation: v.getBigUint64(PLACE + 8, true) };
}
