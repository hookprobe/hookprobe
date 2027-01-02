/**
 * refused — the device's short answers to an owner's write, in words (os/kernel/kernel/src/actionapi.rs, ownerapi.rs).
 * One list for every page. An answer that is not in it is shown as the device gave it: many are whole sentences already.
 */
const WORDS: Record<string, string> = {
  // mcauth.rs `reauth` answers the same for a wrong password and, after MAX_FAILS_PER_WINDOW of them, for every password
  're-authentication failed': 'The device did not accept the password, so nothing changed. After five wrong tries, wait a minute: until then it does not accept the right one either.',
  'rate limited: at most 20 writes a minute per session': 'Too many changes in a minute. Wait a moment and try again.',
  'management floor': 'You reach Mission Control through the network of this address, so the device leaves it alone.',
  'journal full': 'The device\u2019s settings journal is full.',
  'reason required': 'Give a reason of at least 3 characters.',
  replay: 'The request was sent twice; try again.',
  origin: 'The request did not come from this page; reload and try again.',
  csrf: 'Your session expired; reload and try again.',
};

/** What the page says. `lead` is the sentence before an answer that this list does not know. */
export function refusedText(why: string | undefined, lead = 'The device refused it'): string {
  return WORDS[why ?? ''] ?? `${lead}: ${(why || 'it gave no reason').replace(/^refused: /, '')}`;
}
