/**
 * keyChange — what is signed when the owner's signing key changes (ADR 0058 D3). Pure, with no imports, so the unit tests can
 * compare it with os/kernel/tools/policy-sign.py. Signing is in signing.ts.
 */
const enc = (s: string) => new TextEncoder().encode(s);
const unhex = (h: string, n: number): Uint8Array => {
  if (h.length !== n * 2 || !/^[0-9a-f]*$/i.test(h)) throw new Error(`Not ${n} bytes as hex digits.`);
  return Uint8Array.from({ length: n }, (_, i) => parseInt(h.slice(2 * i, 2 * i + 2), 16));
};
const join = (...parts: Uint8Array[]): Uint8Array => Uint8Array.from(parts.flatMap((p) => [...p]));

/** The device that the order is for, as GET /api/anchor says it, or null when it takes only the order of before. An image that
 *  knows `HQROT2` names it first in `rotate_message`, and only while its trust record has the MAC of the device. So nothing has
 *  to be tried twice, and the order without a device is not signed for a device that takes the better one. */
export const orderDevice = (a: { device_id?: string | null; rotate_message?: string }): string | null =>
  a.device_id && a.rotate_message?.startsWith('HQROT2') ? a.device_id : null;

/** `order`: what the key in force signs. `proof`: what the new key signs, to show that somebody has it.
 *    with a device     both sign "HQROT2" | device 16 | old key 32 | new key 32 | generation u64 LE: good on this device only
 *    without           "HQROT1" | new key 32 | generation, and "HQENR1" | new key: good wherever the old key is trusted */
export function changeOrder(oldKey: string, newKey: string, generation: number, device: string | null): { order: Uint8Array; proof: Uint8Array } {
  const gen = new Uint8Array(8);
  new DataView(gen.buffer).setBigUint64(0, BigInt(generation), true);
  const to = unhex(newKey, 32);
  if (device === null) return { order: join(enc('HQROT1'), to, gen), proof: join(enc('HQENR1'), to) };
  const order = join(enc('HQROT2'), unhex(device, 16), unhex(oldKey, 32), to, gen);
  return { order, proof: order };
}
