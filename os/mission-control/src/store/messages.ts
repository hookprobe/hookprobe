// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * messages — what visitors of this machine's website wrote in its form (`/api/messages`, kernel `messages.rs`; ADR 0097 A2).
 *
 * The device keeps them closed. Only the device password opens them, for the session that typed it, and for 15 minutes without use.
 * The list has times only; each message is asked for alone, and nothing of it is kept here after the page is left.
 * What is in a message comes from a stranger: it is shown as text and nothing else. A device without `/api/messages` shows nothing of this.
 */
import { createSignal } from 'solid-js';
import { fetchJson } from './api';
import { post, said } from './actions';

export interface MessageRow { id: string; came: number | null; answered: number | null }
export interface MessagesView {
  /** off: this machine has no place for them · none: nobody can write yet · ready · damaged · unread: the disk did not answer */
  key: 'off' | 'none' | 'ready' | 'damaged' | 'unread';
  open: boolean;
  loading: boolean;
  why: string | null;
  taken: number;
  room: number;
  clock: boolean;
  list: MessageRow[];
  more: boolean;
}
export interface Message { name: string; email: string; topic: string; text: string }
type Result = { ok: boolean; refused?: string; failed?: boolean };

/** The refusals that the page does something about (kernel `messages.rs`). */
export const OTHER_KEY = 'the messages are closed with another owner key: type the former one too, or begin anew without them';
const WORDS: Record<string, string> = {
  're-authentication failed': 'The device password is wrong. Nothing changed.',
  'this is not the former owner key': 'The former password is not the right one either. Nothing changed.',
  'the messages are not open: type the owner key': 'The messages are closed again. Open them with the device password.',
  'rate limited: at most 20 writes a minute per session': 'Too many changes in a minute. Wait a moment and try again.',
  [OTHER_KEY]: 'The messages are still closed with the former device password.',
};
export const inWords = (r: Result): string => (r.failed ? r.refused! : WORDS[r.refused ?? ''] ?? `The device refused it: ${r.refused}.`);

export const [messagesView, setMessagesView] = createSignal<MessagesView | null>(null);
/** Rows older than the first page, once the owner asks for them. */
export const [older, setOlder] = createSignal<{ list: MessageRow[]; more: boolean } | null>(null);

export async function refreshMessages(): Promise<void> {
  try { setMessagesView(await fetchJson<MessagesView>('/api/messages')); setOlder(null); } catch { /* this device has no such form, or did not answer: what was known stays */ }
}
export const rows = (): MessageRow[] => [...(messagesView()?.list ?? []), ...(older()?.list ?? [])];
export const hasMore = (): boolean => older()?.more ?? messagesView()?.more ?? false;
export async function showOlder(): Promise<void> {
  const last = rows().at(-1);
  if (!last) return;
  const v = await fetchJson<MessagesView>(`/api/messages?before=${last.id}`);
  setOlder({ list: [...(older()?.list ?? []), ...v.list], more: v.more });
}

const write = async (path: string, f: Record<string, string>): Promise<Result> => {
  const r = await said(post<Result>(`/api/messages/${path}`, f));
  await refreshMessages();
  return r;
};
/** `former`: if they are still closed with that one. `anew`: give up all that is there, and begin with a new key. */
export const openMessages = (key: string, more: { former?: string; anew?: boolean } = {}): Promise<Result> =>
  write('open', { owner_key: key, ...(more.former ? { former_key: more.former } : {}), ...(more.anew ? { anew: '1' } : {}) });
export const closeMessages = (): Promise<Result> => write('close', {});
export const markAnswered = (id: string): Promise<Result> => write('answered', { id });
export const deleteMessage = (id: string): Promise<Result> => write('delete', { id });

/** One message, or why not. */
export async function readMessage(id: string): Promise<Message | string> {
  const r = await fetch(`/api/messages/one?id=${id}`, { credentials: 'same-origin' }).catch(() => null);
  const j = r && (await r.json().catch(() => null)) as (Result & Message) | null;
  if (r?.status === 401) return 'Your sign-in has ended. Sign in again.';
  if (!j) return 'The device did not answer. Try again.';
  return j.ok ? { name: j.name, email: j.email, topic: j.topic, text: j.text } : inWords(j);
}
