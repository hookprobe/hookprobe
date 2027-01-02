/**
 * AccountsPanel — Administration → Accounts: the database that holds the accounts people sign in with on this machine
 * (`/api/accounts/database`, ADR 0092). Only on a device that answers it.
 */
import { type Component, For, Show, createSignal, onCleanup } from 'solid-js';
import { approve, askOwnerKey } from '../store/approve';
import { accountsDatabase, refreshAccountsDatabase, removeDatabase, setDatabase } from '../store/accountsDatabase';
import { checkDatabase, databaseReady, type DatabaseForm } from '../store/databaseForm';
import Answer from './Answer';

const field = { font: 'inherit', 'font-size': '16px', 'min-height': '44px', padding: '8px', background: 'var(--hp-surface)', color: 'var(--hp-text-primary)', border: '1px solid var(--hp-border)', 'border-radius': 'var(--hp-radius)', width: '100%', 'box-sizing': 'border-box' } as const;
const EMPTY: DatabaseForm = { address: '', name: '', user: '', password: '', authority: '' };
const FIELDS: [keyof DatabaseForm, string, string][] = [
  ['address', 'Address and port', '10.0.0.5:3306'], ['name', 'Name in the database\u2019s certificate', ''], ['user', 'User', ''], ['password', 'Password', ''],
];

const AccountsPanel: Component = () => {
  const v = () => accountsDatabase()!;
  const [form, setForm] = createSignal<DatabaseForm | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [note, setNote] = createSignal<{ ok: boolean; text: string } | null>(null);
  const wrong = () => checkDatabase(form() ?? EMPTY);
  const put = (k: keyof DatabaseForm, x: string) => setForm({ ...(form() ?? EMPTY), [k]: x });
  // While it is on its way, the owner waits for it; later a look now and then is enough.
  let n = 0;
  const timer = setInterval(() => { if (v().state === 'opening' || v().state === 'waiting' || ++n % 10 === 0) void refreshAccountsDatabase(); }, 3000);
  onCleanup(() => { clearInterval(timer); setForm(null); });

  const open = () => { setNote(null); setForm({ ...EMPTY, address: v().address ?? '', name: v().name ?? '', user: v().user ?? '' }); };
  const connect = async () => {
    const f = form()!;
    const key = await askOwnerKey('Connect to this database?', `The device signs in at ${f.address} as ${f.user}, and only if the database shows a certificate for "${f.name}" from this authority.`, 'Connect');
    if (!key) return;
    setBusy(true); setNote(null);
    const r = await setDatabase(f, key);
    setBusy(false); setNote(r);
    if (r.ok) setForm(null);
  };
  const remove = async () => {
    const key = (await approve({ title: 'Remove the database?', body: 'Everybody who is signed in with an account is signed out now, and nobody can sign in with one until you set a database again. The accounts stay in the database.', confirm: 'Remove', destructive: true, key: {} }))?.key;
    if (!key) return;
    setBusy(true); setNote(null);
    const r = await removeDatabase(key);
    setBusy(false); setNote(r.ok ? { ok: true, text: 'Removed.' } : r);
  };

  return (<>
    <div class="pcard" aria-label="Database of accounts now">
      <p class="l0-label">Database of accounts</p>
      <p class="l0-card-sub" role="status">{v().state === 'none' ? 'None is set, so nobody can sign in with an account yet. Your own sign-in does not need it.'
        : v().state === 'opening' ? 'Connecting…'
        : v().state === 'ready' ? 'Connected.'
        : `Not connected: ${v().why ?? 'the device gave no reason'}. Until it is, nobody can be added or removed. Your own sign-in goes on working.`}</p>
      <Show when={!v().program}><p class="gate-reason">The program that makes the connection is not installed on this machine.</p></Show>
      <Show when={v().set}>
        <span class="prow"><span>Address</span><span>{v().address}</span></span>
        <span class="prow"><span>Name in its certificate</span><span style={{ 'overflow-wrap': 'anywhere' }}>{v().name}</span></span>
        <span class="prow"><span>User</span><span>{v().user}</span></span>
        <span class="prow"><span>Password</span><span>set, and never shown</span></span>
        <span class="prow"><span>Authority (SHA-256)</span><span class="xp-mono" style={{ 'overflow-wrap': 'anywhere' }}>{v().authority_sha256}</span></span>
      </Show>
      <Answer text={note()?.text} class={note()?.ok ? 'go-state--up' : 'plan-diff-warn'} style={{ margin: 0 }} />
      <Show when={!form()}>
        <Show when={v().set}><p class="pcard-note">If you remove it, everybody who is signed in with an account is signed out.</p></Show>
        <div class="l0-card-foot" style={{ display: 'flex', gap: '8px', 'flex-wrap': 'wrap' }}>
          <button class={`hp-btn${v().set ? '' : ' hp-btn--primary'}`} disabled={busy()} onClick={open}>{v().set ? 'Change' : 'Set the database'}</button>
          <Show when={v().set}><button class="hp-btn" disabled={busy()} onClick={() => void remove()}>Remove</button></Show>
        </div>
      </Show>
    </div>
    <Show when={form()}>
      <form class="pcard" aria-label="Set the database" autocomplete="off" onSubmit={(e) => { e.preventDefault(); void connect(); }}>
        <p class="l0-label">{v().set ? 'Change the database' : 'Set the database'}</p>
        <Show when={v().set}><p class="l0-card-sub">Type the password and the certificate again, whichever field you change.</p></Show>
        <For each={FIELDS}>{([k, label, example]) => (
          <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>{label}
            <input type={k === 'password' ? 'password' : 'text'} style={field} value={form()![k]} placeholder={example} autocomplete={k === 'password' ? 'new-password' : 'off'} autocapitalize="off" spellcheck={false}
              aria-invalid={!!wrong()[k]} disabled={busy()} onInput={(e) => put(k, e.currentTarget.value)} />
            <Show when={wrong()[k]}><span class="plan-diff-warn">{wrong()[k]}</span></Show></label>
        )}</For>
        <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Certificate of the authority that signed the database’s certificate
          <textarea rows={6} class="xp-mono" style={{ ...field, 'font-size': '13px', resize: 'vertical' }} value={form()!.authority} placeholder="-----BEGIN CERTIFICATE-----" autocapitalize="off" spellcheck={false}
            aria-invalid={!!wrong().authority} disabled={busy()} onInput={(e) => put('authority', e.currentTarget.value)} />
          <Show when={wrong().authority}><span class="plan-diff-warn">{wrong().authority}</span></Show></label>
        <div class="l0-card-foot" style={{ display: 'flex', gap: '8px', 'flex-wrap': 'wrap' }}>
          <button type="submit" class="hp-btn hp-btn--primary" disabled={busy() || !databaseReady(form()!)}>Connect</button>
          <button type="button" class="hp-btn" disabled={busy()} onClick={() => setForm(null)}>Cancel</button>
        </div>
      </form>
    </Show>
  </>);
};

export default AccountsPanel;
