// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/** databaseForm: what may be sent as the database of accounts (`accountsDatabase.ts`). It only spares a round trip: the device decides. */
export interface DatabaseForm { address: string; name: string; user: string; password: string; authority: string }

const CERT = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
const MOST = 1600;

/** What is wrong with each field, in words, or nothing. An empty field is not wrong yet, and the form is not ready with it. */
export function checkDatabase(f: DatabaseForm): Partial<Record<keyof DatabaseForm, string>> {
  const out: Partial<Record<keyof DatabaseForm, string>> = {};
  const a = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{1,5})$/.exec(f.address);
  if (f.address && !(a && a.slice(1, 5).every((n) => +n <= 255) && +a[5] >= 1 && +a[5] <= 65535)) out.address = 'Give a number and a port, for example 10.0.0.5:3306. A name does not work here.';
  if (f.name && !/^[A-Za-z0-9 .\-_:/@]{1,64}$/.test(f.name)) out.name = 'The name has 1 to 64 letters, digits, spaces or . - _ : / @';
  if (f.user && !/^[A-Za-z0-9.\-_]{1,32}$/.test(f.user)) out.user = 'The user has 1 to 32 letters, digits or . - _';
  const long = new TextEncoder().encode(f.password).length; // the device counts bytes
  if (f.password && (long < 12 || long > 128)) out.password = 'The password has 12 to 128 characters.';
  const certs = [...f.authority.matchAll(CERT)];
  if (/PRIVATE KEY/.test(f.authority)) out.authority = 'This is a private key. Paste the certificate alone, and keep the key where it was.';
  else if (f.authority.trim() && !certs.length) out.authority = 'Paste one certificate, with its BEGIN and END lines.';
  else if (certs.length > 1) out.authority = 'These are several certificates. Paste only the one of the authority.';
  else if (certs.length && Math.floor((certs[0][1].replace(/[\s=]/g, '').length * 3) / 4) > MOST) out.authority = `This certificate is larger than the ${MOST.toLocaleString('en-GB')} bytes that the device takes.`;
  return out;
}
export const databaseReady = (f: DatabaseForm): boolean => Object.values(f).every((v) => v.trim()) && !Object.keys(checkDatabase(f)).length;
/** The certificate alone, without what stands around it. */
export const certificate = (text: string): string => text.match(CERT)?.[0] ?? '';
