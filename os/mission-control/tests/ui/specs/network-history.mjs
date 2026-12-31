// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Network history" on the incident view (NetworkHistory.tsx, ADR 0089 Amendment A4).
//  - preview and a device that does not state `graph_explain`: no card, no request;
//  - a device that states it: the newest detections are asked about, one block per address;
//  - an inferred name is said to be inferred; a name from the connection is not;
//  - nothing held: the device's own sentence; no answer at all: said so, nothing invented;
//  - text from the device never becomes markup.
const ID = 'inc:heqk:10.0.0.7';
const rec = (o) => ({ hop: 'own', class: 'observed', confidence_permille: 950, from: 'a1', to: 'b2', port: 0, count: 1, last_s: 10, ...o });

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const card = page.locator('[data-network-history]');
  let asked = [], busy = false, clock = null, clockAsked = 0, walks = [], parts = {};
  const device = async (grant, answers) => {
    asked = []; clockAsked = 0; walks = [];
    await page.unroute('**/api/**').catch(() => {});
    await page.route('**/api/**', (r) => {
      const u = new URL(r.request().url());
      const p = u.pathname;
      if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
      if (p === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], ...(grant ? { graph_explain: true } : {}), denied: {} }));
      if (p === '/api/graph/walk') { const n = u.searchParams.get('from'); walks.push(`${u.searchParams.get('dev')}:${n}`); return parts[n] ? r.fulfill(json(parts[n])) : r.fulfill(json({}, 503)); }
      if (p === '/api/graph') { clockAsked += 1; return clock === null ? r.fulfill(json({}, 503)) : r.fulfill(json({ mode: 'observe', feed: { since_s: clock } })); }
      if (p === '/api/graph/explain' && busy) return r.fulfill(json({}, 503));
      if (p === '/api/graph/explain') { const n = u.searchParams.get('det'); asked.push(n); return answers[n] ? r.fulfill(json(answers[n])) : r.fulfill(json({ error: 'unknown' }, 404)); }
      if (p === `/api/incidents/${encodeURIComponent(ID)}`) {
        return r.fulfill(json({ id: ID, ts: 1795000000, title: 'Beaconing from 10.0.0.7', device_ip: '10.0.0.7', priority: 'medium', status: 'open', threat_score: 0.4,
          explanation: { why: 'Regular connections seen.', confidence: 0.8, evidence: 4, model: null, related_events: ['det:heqk:8', 'det:heqk:7', 'det:heqk:6', 'det:heqk:5'] },
          attack_path: { incident: ID, node_count: 0, edge_count: 0, nodes: [], edges: [] } }));
      }
      return r.fulfill(json({}, 404));
    });
    await go(`/investigate/incident/?id=${encodeURIComponent(ID)}`, 1800);
  };
  const full = { det: 8, device: 3, address: '203.0.113.9', total: 4, others: 2, served: 4, complete: true,
    connections: [rec({ kind: 'tcp', port: 443, count: 12 })], asked: [rec({ kind: 'asked', name: 'cdn.example.net' })],
    names: [rec({ hop: 'named_asked', kind: 'answered', class: 'inferred', name: 'cdn.example.net', asked: true }), rec({ hop: 'named', kind: 'answered', class: 'observed', name: 'example.net', asked: false })] };
  const edge = (o) => rec({ hop: 'own', ...o });
  parts = { 0: { device: 3, from: 0, total: 8, served: 2, next: 2, complete: true, edges: [edge({ kind: 'tcp', port: 443, to: 'c1' }), edge({ kind: 'udp', port: 53, to: 'c2' })] },
    2: { device: 3, from: 2, total: 8, served: 6, next: null, complete: true, edges: [edge({ kind: 'many_tcp', to: 'c3' }), edge({ kind: 'asked', to: 'd1', name: 'cdn.example.net' }), edge({ kind: 'asked', to: 'd2', name: 'only.example' }),
      edge({ hop: 'named_asked', kind: 'answered', class: 'inferred', from: 'd1', to: 'c1', name: 'cdn.example.net' }), edge({ hop: 'named', kind: 'answered', from: 'd3', to: 'c3', name: 'odd.example' }), edge({ hop: 'named', kind: 'answered', from: 'd4', to: 'c3', name: '<img src=x>' })] } };
  const none = { det: 6, device: 3, address: '198.51.100.1', total: 0, others: 0, connections: [], asked: [], names: [], served: 0, complete: true, note: 'no network history kept for this period' };

  await go('/investigate/incident/', 1800);
  ok(!(await vis(card)), 'preview: no card');

  await device(false, { 8: full });
  ok(await seen(page.locator('text=Beaconing from 10.0.0.7').first(), 5000) && !(await vis(card)) && asked.length === 0, 'a device that does not state graph_explain: no card, nothing asked');

  await device(true, { 8: full, 7: { ...full, det: 7 }, 6: none });
  const a = card.locator('[data-address="203.0.113.9"]');
  ok(await seen(a, 5000) && asked.slice().sort().join() === '6,7,8', 'granted: the three newest detections are asked about, the oldest is not');
  ok((await card.locator('[data-address]').count()) === 2, 'two detections to one address are one block');
  ok(await vis(a.locator('[data-row]', { hasText: 'This device started a connection: TCP port 443, 12 times.' })), 'the connection in plain words');
  ok(await vis(a.locator('[data-started-note]', { hasText: 'Whether it was answered or blocked is not held here.' })) && !/connected/.test(await a.innerText()), 'a first packet is not called a connection made');
  ok(await vis(a.locator('[data-row]', { hasText: 'Probably cdn.example.net' }).filter({ hasText: 'inferred from a DNS answer, not confirmed by the connection; this device asked for a name in this domain once' })), 'an inferred name is said to be inferred, with the device’s own question for it');
  ok(await vis(a.locator('[data-row]', { hasText: 'Known as example.net' }).filter({ hasText: 'named by the connection itself' })), 'a name from the connection is said to be known');
  const fits = await a.locator('[data-row]').evaluateAll((els) => els.every((e) => e.scrollWidth <= e.clientWidth + 1));
  ok(fits, 'no row is cut off: the text wraps inside the card');
  ok(await vis(a.locator('text=2 other devices on this network also started a connection to this address.')), 'how common the address is here');
  ok(await vis(card.locator('[data-address="198.51.100.1"]').locator('text=no network history kept for this period')), 'nothing held: the device’s own sentence');
  ok(/only since it last started/.test(await card.innerText()), 'the card says how far back it can look');
  const reach = card.locator('[data-device-reach]');
  ok((await card.locator('button, input, a').count()) === 1 && await vis(reach.locator('button', { hasText: 'Where else did this device try to go?' })) && walks.length === 0, 'one button, and the walk is not asked for before it is pressed');
  await reach.locator('button').click();
  ok(await seen(reach.locator('text=This device started connections to 3 addresses. For 1 of them no name is known.'), 5000), 'the addresses are counted over both parts');
  ok(walks.join() === '3:0,3:2', `the walk of the device in the answer, part after part (${walks})`);
  const list = (t) => reach.locator(`[data-reach="${t}"] li`).allInnerTexts();
  ok((await list('Asked for and tried')).join() === 'cdn.example.net (probably)', 'a joined name is said to be probable');
  ok(await vis(reach.locator('text=It asked for a name in this domain and started')) && !/asked for the name|for the name is held/.test(await reach.innerText()), 'the graph holds domains, and the lists say no more than that');
  ok((await list('Tried without asking')).join() === 'odd.example', 'a name of an address that the device did not ask for stands apart');
  ok((await list('Only asked for')).join() === 'only.example', 'a name without a connection stands apart');
  ok(!(await vis(reach.locator('button'))) && (await reach.locator('img').count()) === 0, 'no markup from the device');
  ok(clockAsked === 1 && !/last at/.test(await card.innerText()), 'the device gives no clock: no time is said, and it is asked for once');

  // the record was last seen at second 4,700 of the device's running, and the device is at second 5,000: five minutes ago
  clock = 5000;
  await device(true, { 8: { ...full, connections: [rec({ kind: 'tcp', port: 443, count: 12, last_s: 4700 })], asked: [rec({ kind: 'asked', name: 'cdn.example.net', count: 3, last_s: 4700 })] } });
  const row = card.locator('[data-address="203.0.113.9"] [data-row]').first();
  const five = new Date(Date.now() - 300e3), near = (d) => `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  const said = (await seen(row, 5000)) ? await row.innerText() : '';
  ok([near(five), near(new Date(five.getTime() - 60e3))].some((m) => said === `This device started a connection: TCP port 443, 12 times, last at ${m}.`), `when the last one was, from the device’s own seconds (“${said}”)`);
  ok(/as it stood at \d\d:\d\d\./.test(await card.innerText()), 'the card says when it was read');
  const lookup = await card.locator('[data-row]', { hasText: 'Probably cdn.example.net' }).innerText();
  ok(/this device asked for names in this domain 3 times, last at \d\d:\d\d$/.test(lookup.trim()) && lookup.includes(said.slice(-6, -1)), `when the device last asked for the name, by the same clock (“${lookup.replace(/\s+/g, ' ')}”)`);
  ok(/named by the connection itself$/.test((await card.locator('[data-row]', { hasText: 'Known as example.net' }).innerText()).trim()), 'a name the device did not ask for says nothing about asking');
  clock = 12;
  await device(true, { 8: { ...full, connections: [rec({ kind: 'tcp', port: 443, count: 12, last_s: 4700 })] } });
  ok(await seen(row, 5000) && (await row.innerText()) === 'This device started a connection: TCP port 443, 12 times.', 'a clock behind the record (the device started again): no time, not a wrong one');
  clock = null;
  await device(true, { 8: { ...none, det: 8, device: null } });
  ok(await seen(card.locator('text=cannot tell which device'), 5000) && clockAsked === 0, 'nothing to time: the clock is not asked for');

  await device(true, {});
  ok(await seen(card.locator('text=no longer holds this'), 5000) && (await card.locator('[data-address]').count()) === 0, 'detections the device no longer has: said so');
  await device(true, { 8: { det: 8, device: 3, address: '203.0.113.9', total: null, others: null, connections: [], asked: [], names: [], served: 0, complete: false } });
  ok(await seen(card.locator('text=The device did not answer.'), 5000) && !/Nothing is held|No other device/.test(await card.innerText()), 'the graph server does not answer: not called "nothing is held"');
  await device(true, { 8: { ...none, det: 8, device: null } });
  ok(await seen(card.locator('text=cannot tell which device on this network this was'), 5000) && !/no network history kept|No other device/.test(await card.innerText()), 'a source the device cannot name: nothing was looked up, and that is what it says');
  // the same case as the kernel side has announced it (K8 part 5), with and without numbers
  for (const a of [{ others: null, note: 'this detection names no device of this network' }, { others: null, total: null, complete: false, note: 'this detection names no device of this network' }]) {
    await device(true, { 8: { ...none, det: 8, device: null, ...a } });
    ok(await seen(card.locator('text=cannot tell which device on this network this was'), 5000) && !/did not answer|other device/.test(await card.innerText()), `nobody looked, as announced (total ${a.total === null ? 'null' : 0}): the same sentence, and not “did not answer”`);
  }
  busy = true;
  await device(true, { 8: full });
  ok(await seen(card.locator('text=The device did not answer.'), 5000) && (await card.locator('[data-address]').count()) === 0, 'no answer: said so, nothing invented');
  busy = false;
  ok(await seen(card.locator('[data-address="203.0.113.9"]'), 14000) && !(await vis(card.locator('text=did not answer'))), 'it asks again by itself, and the answer takes the place of the message');

  await device(true, { 8: { ...full, names: [rec({ kind: 'answered', class: 'observed', name: '<img src=x onerror=alert(1)>' })], note: '<b>x</b>', complete: false } });
  ok(await seen(card.locator('[data-address="203.0.113.9"]'), 5000) && (await card.locator('img, b').count()) === 0 && !(await vis(card.locator('text=Known as'))), 'a name off the pattern is left out and never becomes markup');
  ok(await vis(card.locator('text=The device could not give everything it holds.')), 'an incomplete answer says so');

  // the walk breaks off: what came is shown and said not to be whole; with nothing at all, no picture
  delete parts[2];
  await device(true, { 8: full });
  await seen(reach, 5000); await reach.locator('button').click();
  ok(await seen(reach.locator('text=This device started connections to at least 2 addresses.'), 5000) && await vis(reach.locator('text=names can be missing here')), 'half a walk is said to be half');
  parts = {};
  await device(true, { 8: full });
  await seen(reach, 5000); await reach.locator('button').click();
  ok(await seen(reach.locator('text=The device did not answer. Press the button'), 5000) && (await reach.locator('li').count()) === 0 && await vis(reach.locator('button')), 'no walk: said so, with a way to try again');
  await device(true, { 6: { ...none, device: null } });
  ok(await seen(card.locator('text=cannot tell which device'), 5000) && !(await vis(reach)), 'a device that the graph does not know has no button');

  // which devices used the address: only where the device states graph_users, and only when asked
  const usersOf = card.locator('[data-address-users]');
  await device(true, { 8: full });
  ok(await seen(card.locator('[data-address="203.0.113.9"]'), 5000) && !(await vis(usersOf)), 'a device without the route: no button');
  let who = [], lists = null;
  const user = (d, how, last_s, count, mac = `02:00:00:00:00:0${d}`) => ({ device: d, mac, how, first_h: 0, last_s, count });
  const withUsers = async () => {
    who = [];
    await device(true, { 8: full });
    await page.route('**/api/capabilities', (r) => r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], graph_explain: true, graph_users: true, denied: {} })));
    await page.route('**/api/devices*', (r) => r.fulfill(json({ count: 2, devices: [{ id: 1, ip: '10.0.0.7', mac: '02:00:00:00:00:03', hostname: 'laptop' }, { id: 2, ip: '10.0.0.8', mac: '02:00:00:00:00:04', hostname: 'host-4', label: '<img src=x>' }] })));
    await page.route('**/api/graph/users*', (r) => { who.push(new URL(r.request().url()).search); return lists ? r.fulfill(json(lists)) : r.fulfill(json({}, 503)); });
    await go(`/investigate/incident/?id=${encodeURIComponent(ID)}`, 1800);
    await seen(usersOf, 5000);
  };
  const items = (title) => usersOf.locator(`[data-users="${title}"] li`).allInnerTexts();
  lists = { now_s: 5000, users: [user(3, ['tcp'], 4600, 12), user(4, ['tcp', 'udp'], 4700, 2), user(5, ['udp'], 4500, 1)], users_total: 3,
    names: [{ id: 'd1', class: 'inferred', last_s: 4700, name: 'example.net', users: [user(6, ['asked'], 4700, 3, null)], users_total: 1 }], names_total: 1, complete: true };
  await withUsers();
  ok(await vis(usersOf.locator('button', { hasText: 'Which devices used this address?' })) && who.length === 0, 'one button for the address, and nothing is asked before it is pressed');
  await usersOf.locator('button').click();
  await seen(usersOf.locator('li').first(), 5000);
  const got = await items('Started a connection to it');
  ok(who.join() === '?address=203.0.113.9' && got.length === 3, `the address is asked for, once (${who})`);
  ok(/^<img src=x>: TCP and UDP, 2 times, last at \d\d:\d\d$/.test(got[0]) && (await usersOf.locator('img').count()) === 0, `the owner's name for the device, the newest first, never markup (“${got[0]}”)`);
  ok(/^laptop \(the device of this detection\): TCP, 12 times, last at/.test(got[1]) && /^02:00:00:00:00:05: UDP, once, at/.test(got[2]), `the detection's own device is marked, one without a name has its hardware address (“${got[1]}”, “${got[2]}”)`);
  ok(/^A device that is no longer known: 3 times/.test((await items('Asked for example.net'))[0]) && await vis(usersOf.locator('text=may have reached it at another address')), 'who only asked for the name stands apart');
  ok(!/connected/.test(await usersOf.innerText()) && !(await vis(usersOf.locator('text=devices can be missing'))), 'a first packet is not called a connection made');
  lists = { now_s: 5000, users: [], users_total: 4, names: [], names_total: 0, complete: false };
  await withUsers(); await usersOf.locator('button').click();
  ok(await seen(usersOf.locator('text=None in the part that came.'), 5000) && await vis(usersOf.locator('text=devices can be missing here')) && !(await vis(usersOf.locator('text=No device on this network'))), 'a cut list is not called "no device"');
  lists = null;
  await withUsers(); await usersOf.locator('button').click();
  ok(await seen(usersOf.locator('text=The device did not answer. Press the button'), 5000) && await vis(usersOf.locator('button')), 'no answer: said so, with a way to try again');
}
