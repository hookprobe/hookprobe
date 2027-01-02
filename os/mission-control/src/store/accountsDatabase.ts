// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * accountsDatabase — where this machine finds the accounts that people sign in with (`/api/accounts/database`, ADR 0092).
 *
 * No answer of the device holds the password, and nothing typed here is kept after it was sent. The password and the certificate
 * are typed again with every change, so that an open session alone cannot send the stored password to an address of its own.
 * A device without this request shows nothing of it.
 */
import { createSignal } from 'solid-js';
import { fetchJson } from './api';
import { post, said } from './actions';
import { refusedText } from './refused';
import { certificate, type DatabaseForm } from './databaseForm';

export interface AccountsDatabase {
  set: boolean;
  address: string | null;
  /** The name in the database's certificate. */
  name: string | null;
  user: string | null;
  authority_sha256: string | null;
  /** none: nothing is entered · waiting: not open, `why` says it · opening · ready: signed in at the database */
  state: 'none' | 'waiting' | 'opening' | 'ready';
  why: string | null;
  /** Whether the program that makes the connection is installed. */
  program: boolean;
}

export const [accountsDatabase, setAccountsDatabase] = createSignal<AccountsDatabase | null>(null);
export async function refreshAccountsDatabase(): Promise<void> {
  try { setAccountsDatabase(await fetchJson<AccountsDatabase>('/api/accounts/database')); } catch { /* this device has no accounts, or did not answer: what was known stays */ }
}

type Result = { ok: boolean; refused?: string; failed?: boolean };
const write = async (f: Record<string, string>): Promise<{ ok: boolean; text: string }> => {
  const r = await said(post<Result>('/api/accounts/database', f));
  await refreshAccountsDatabase();
  return { ok: r.ok, text: r.ok ? '' : r.failed ? r.refused! : refusedText(r.refused) };
};
export const setDatabase = (f: DatabaseForm, key: string): Promise<{ ok: boolean; text: string }> =>
  write({ op: 'set', ...f, authority: certificate(f.authority), owner_key: key });
export const removeDatabase = (key: string): Promise<{ ok: boolean; text: string }> => write({ op: 'remove', owner_key: key });
