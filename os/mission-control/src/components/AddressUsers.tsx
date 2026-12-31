// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * AddressUsers — "Which devices used this address?", under each address of a network history (ADR 0089 D1, K7).
 *
 * After an alert this is the next question: is it one device, or more of them? One button, and nothing is asked before it is pressed.
 * `GET /api/graph/users` gives the devices that started a connection to the address, and for each name of the address the devices
 * that asked for the name: two devices of one service often get two addresses, so the first list alone would say "only this
 * device" too often. Read-only. Shown only where the device states `graph_users`.
 */
import { type Component, For, Show, createSignal } from 'solid-js';
import { fetchJson, type DevicesResponse } from '../store/api';
import { cap } from '../store/capabilities';
import { named } from '../store/deviceNames';
import { USERS_CAP, ageS, minuteText, parseUsers, userText, type AddressUser, type AddressUsers as Users } from '../store/graphExplain';

/** `device`: the graph's number of the detection's own device. */
const AddressUsers: Component<{ address: string; device: number | null }> = (p) => {
  const [data, setData] = createSignal<Users | null>(null);
  const [names, setNames] = createSignal(new Map<string, string>());
  const [readAt, setReadAt] = createSignal(0);
  const [state, setState] = createSignal<'closed' | 'asking' | 'done' | 'error'>('closed');

  const ask = async () => {
    setState('asking');
    const [users, devices] = await Promise.all([
      fetchJson<unknown>(`/api/graph/users?address=${encodeURIComponent(p.address)}`).then(parseUsers, () => null),
      fetchJson<DevicesResponse>('/api/devices?limit=256').then((d) => d.devices ?? [], () => []),
    ]);
    setReadAt(Date.now() / 1000);
    setNames(new Map(devices.flatMap((d) => { const n = d.mac && named(d); return n ? [[d.mac!.toLowerCase(), n.name] as const] : []; })));
    setData(users);
    setState(users ? 'done' : 'error');
  };
  /** The name it has on every page, else its hardware address. */
  const who = (u: AddressUser) => (u.mac === null ? 'A device that is no longer known' : names().get(u.mac) ?? u.mac);
  const what = (u: AddressUser) => { const age = ageS(u.last, data()!.now); return userText(u, age === null ? '' : minuteText(readAt() - age)); };

  const List: Component<{ title: string; users: AddressUser[]; none: string }> = (l) => (
    <div data-users={l.title}>
      <p style={{ margin: 'var(--hp-space-8) 0 0', 'overflow-wrap': 'anywhere' }}><strong>{l.title}</strong> ({l.users.length})</p>
      <Show when={l.users.length > 0} fallback={<p class="pcard-note">{l.none}</p>}>
        <ul style={{ margin: 0, 'padding-left': 'var(--hp-space-16)', 'overflow-wrap': 'anywhere' }}>
          <For each={l.users}>{(u) => <li>{who(u)}{u.device === p.device ? ' (the device of this detection)' : ''}<Show when={what(u)}><span class="l0-muted">: {what(u)}</span></Show></li>}</For>
        </ul>
      </Show>
    </div>
  );
  const nobody = (whole: string) => (data()!.complete ? whole : 'None in the part that came.');

  return (
    <Show when={cap(USERS_CAP).state === 'granted'}>
      <div data-address-users>
        <Show when={state() !== 'done'}>
          <button class="hp-btn" disabled={state() === 'asking'} onClick={() => void ask()}>{state() === 'asking' ? 'Asking the device…' : 'Which devices used this address?'}</button>
        </Show>
        <Show when={state() === 'error'}><p class="pcard-note" role="status">The device did not answer. Press the button to try again.</p></Show>
        <Show when={state() === 'done' && data()}>{(_) => (
          <div role="status">
            <List title="Started a connection to it" users={data()!.connected} none={nobody('No device on this network.')} />
            <For each={data()!.names}>{(n) => <List title={`Asked for ${n.name}`} users={n.users} none={nobody('No device on this network.')} />}</For>
            <Show when={data()!.names.length > 0}><p class="pcard-note">A device that asked for a name in one of these domains may have reached it at another address{data()!.names.some((n) => n.inferred) ? ', and a domain can be inferred from a DNS answer' : ''}.</p></Show>
            <Show when={!data()!.complete}><p class="pcard-note">The device did not give everything it holds, so devices can be missing here.</p></Show>
          </div>
        )}</Show>
      </div>
    </Show>
  );
};

export default AddressUsers;
