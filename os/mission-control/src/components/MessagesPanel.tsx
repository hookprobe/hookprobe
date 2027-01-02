/**
 * MessagesPanel — Administration → Messages: what visitors wrote in the form of this machine's website (`/api/messages`, ADR 0097 A2).
 * Only on a device that answers `/api/messages`.
 */
import { type Component, For, Show, createSignal, onCleanup } from 'solid-js';
import { approve, askOwnerKey } from '../store/approve';
import { OTHER_KEY, closeMessages, deleteMessage, hasMore, inWords, markAnswered, messagesView, openMessages, readMessage, refreshMessages, rows, showOlder, type Message, type MessageRow } from '../store/messages';

const day = (s: number) => new Date(s * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
const came = (r: MessageRow) => (r.came === null ? 'before the clock was set' : day(r.came));
const answered = (r: MessageRow) => (r.answered === null ? 'Not answered' : r.answered === 0 ? 'Answered' : `Answered on ${day(r.answered)}`);
const LOST = 'Every message that is here now is lost for good, because nobody can open it any more.';

const MessagesPanel: Component = () => {
  const [shown, setShown] = createSignal<{ id: string; m: Message } | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [note, setNote] = createSignal<{ ok: boolean; text: string } | null>(null);
  /** The password that is right now, while the former one is asked for. */
  const [other, setOther] = createSignal<string | null>(null);
  const v = messagesView;
  const timer = setInterval(() => void refreshMessages().then(() => { if (!v()?.open) setShown(null); }), 30_000);
  onCleanup(() => { clearInterval(timer); setShown(null); setOther(null); });

  const run = async (f: () => Promise<{ ok: boolean; refused?: string; failed?: boolean }>, good: string) => {
    setBusy(true); setNote(null);
    const r = await f();
    setBusy(false);
    setNote({ ok: r.ok, text: r.ok ? good : inWords(r) });
    return r;
  };
  const open = async () => {
    const first = v()?.key === 'none';
    const key = first
      ? await askOwnerKey('Take messages from the website?', 'The device makes a key for the messages and closes it with your device password. Only this password opens them. If you lose it, the messages are lost.', 'Take messages')
      : await askOwnerKey('Open the messages?', 'They stay open for you, and close again after 15 minutes without use.', 'Open');
    if (!key) return;
    const r = await run(() => openMessages(key), first ? 'Visitors can write to you now.' : 'The messages are open.');
    setOther(r.refused === OTHER_KEY ? key : null);
  };
  const withFormer = async () => {
    const key = other(); if (!key) return;
    const former = (await approve({ title: 'Open with the former password', body: 'The device opens the messages with the former device password once, and closes them with the one you have now.', confirm: 'Open', key: { label: 'Former device password' } }))?.key;
    if (former && (await run(() => openMessages(key, { former }), 'The messages are open. From now on the password you have now opens them.')).ok) setOther(null);
  };
  const anew = async () => {
    const key = (await approve({ title: 'Begin again with a new key?', body: LOST, confirm: 'Give them up and begin again', destructive: true, key: {} }))?.key;
    if (key && (await run(() => openMessages(key, { anew: true }), 'There is a new key. Visitors can write to you again.')).ok) { setOther(null); setShown(null); }
  };
  const read = async (id: string) => {
    setNote(null); setShown(null);
    const m = await readMessage(id);
    if (typeof m === 'string') { setNote({ ok: false, text: m }); await refreshMessages(); } else setShown({ id, m });
  };
  const remove = async (r: MessageRow) => {
    if (!(await approve({ title: 'Delete this message?', body: `It came ${came(r)}. It cannot be brought back.`, confirm: 'Delete', destructive: true }))) return;
    if ((await run(() => deleteMessage(r.id), 'Deleted.')).ok && shown()?.id === r.id) setShown(null);
  };
  const full = () => { const a = v()!; return a.room > 0 && a.taken * 5 >= a.room * 4; };

  return (<>
    <div class="pcard" aria-label="Messages now">
      <p class="l0-label">Messages from the website</p>
      <Show when={v()!.key !== 'off' && !v()!.why} fallback={<p class="gate-reason">No messages on this machine: {v()!.why ?? 'it has no place for them'}.</p>}>
        <p class="l0-card-sub">{v()!.key === 'none' ? 'Visitors cannot write to you yet. Whoever sends the form is told so.'
          : v()!.key === 'damaged' ? 'The key of the messages is damaged, so they cannot be opened any more, and no new ones come in.'
          : v()!.key === 'unread' ? 'The disk did not answer. Nothing was changed.'
          : v()!.open ? 'Open for you. They close again after 15 minutes without use.'
          : 'Closed. Only the device password opens them, also if you sign in with a passkey.'}</p>
        <Show when={v()!.loading}><p class="pcard-note">The device is still going through them.</p></Show>
        <Show when={v()!.room > 0}><p class="l0-card-sub" style={{ margin: 0 }}>{v()!.taken.toLocaleString()} of {v()!.room.toLocaleString()} places are taken.</p></Show>
        <Show when={full()}><p class="plan-diff-warn" style={{ margin: 0 }}>There is little room left. When it is full, visitors are told that their message was not received. Delete what you no longer need.</p></Show>
        <Show when={v()!.key === 'ready' && !v()!.loading && !v()!.clock}><p class="pcard-note">Messages are deleted 90 days after the answer, and after one year at the latest. That waits until the clock of this machine has run evenly for an hour.</p></Show>
      </Show>
      <Show when={note()}>{(m) => <p class={m().ok ? 'go-state--up' : 'plan-diff-warn'} role="status" style={{ margin: 0 }}>{m().text}</p>}</Show>
      <Show when={busy()}><p class="pcard-note">The device is working on it. With a password this takes some seconds.</p></Show>
      <div class="l0-card-foot" style={{ display: 'flex', gap: '8px', 'flex-wrap': 'wrap' }}>
        <Show when={(v()!.key === 'none' || v()!.key === 'ready') && !v()!.open && !other()}><button class="hp-btn hp-btn--primary" disabled={busy()} onClick={() => void open()}>{v()!.key === 'none' ? 'Take messages' : 'Open messages'}</button></Show>
        <Show when={other()}><button class="hp-btn hp-btn--primary" disabled={busy()} onClick={() => void withFormer()}>Use the former password</button></Show>
        <Show when={v()!.open}><button class="hp-btn" disabled={busy()} onClick={() => { setShown(null); void run(closeMessages, 'Closed.'); }}>Close</button></Show>
        <Show when={v()!.key === 'damaged' || other() || v()!.open}><button class="hp-btn" disabled={busy()} onClick={() => void anew()}>Begin again with a new key</button></Show>
      </div>
      <Show when={v()!.open}><p class="pcard-note">If somebody else knew your device password, begin again with a new key: another password alone does not close old copies of the disks.</p></Show>
    </div>
    <Show when={shown()}>{(s) => (
      <div class="pcard" aria-label="One message">
        <p class="l0-label">{s().m.topic}</p>
        <span class="prow"><span>From</span><span style={{ 'overflow-wrap': 'anywhere' }}>{s().m.name}</span></span>
        <span class="prow"><span>E-mail</span><a href={`mailto:${encodeURIComponent(s().m.email)}`} style={{ 'overflow-wrap': 'anywhere' }}>{s().m.email}</a></span>
        <p style={{ 'white-space': 'pre-wrap', 'overflow-wrap': 'anywhere', margin: 0 }}>{s().m.text}</p>
        <p class="pcard-note">Nobody has checked the name and the address. This machine sends no e-mail: you answer from your own.</p>
      </div>
    )}</Show>
    <Show when={rows().length}>
      <div class="pcard" aria-label="All messages">
        <p class="l0-label">All messages, the newest first</p>
        <For each={rows()}>{(r) => (
          <div class="prow" style={{ 'flex-wrap': 'wrap', gap: '8px' }}>
            <span>{came(r)}<br /><span class="l0-card-sub">{answered(r)}</span></span>
            <span style={{ display: 'flex', gap: '8px', 'flex-wrap': 'wrap' }}>
              <Show when={v()!.open}><button class="hp-btn" disabled={busy()} aria-label={`Read the message that came ${came(r)}`} onClick={() => void read(r.id)}>Read</button></Show>
              <Show when={r.answered === null}><button class="hp-btn" disabled={busy()} aria-label={`The message that came ${came(r)} is answered`} onClick={() => void run(() => markAnswered(r.id), 'Marked as answered. It is deleted after 90 days.')}>Answered</button></Show>
              <button class="hp-btn" disabled={busy()} aria-label={`Delete the message that came ${came(r)}`} onClick={() => void remove(r)}>Delete</button>
            </span>
          </div>
        )}</For>
        <Show when={hasMore()}><button class="hp-btn" onClick={() => void showOlder().catch(() => setNote({ ok: false, text: 'The device did not answer. Try again.' }))}>Show older ones</button></Show>
      </div>
    </Show>
  </>);
};

export default MessagesPanel;
