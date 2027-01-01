// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Live leg of "Follow the packet" (/investigate/trace; docs/design/follow-the-packet.md), run by os/kernel/tools/mc-e2e.sh
// against heqk after it has attacked the device on port 4444. READ-ONLY: the page only reads.
// It proves what mocked answers cannot: that the kernel's own rows, evidence graph and network history have the shape the page reads.
// Its last part, `withClients`, is for a device that has clients (an access point): see there.

/**
 * The two notices that say "this is not the device's own data": the trace page's DEMO DATA notice and the shell's
 * "Sample data" notice. Three other notices have the same look and say something true about the device: its address is not
 * on its certificate, its signed device list was refused, its settings were switched back. They are no sample data. A CM5
 * that is reached by its management address shows the first of them, and a check that took every notice of this look for
 * demo data failed there on a correct page (the kernel side's run on a CM5, 2027-01-01). Exported for the device spec and
 * for a spec with made-up answers (specs/own-data-notices.mjs).
 */
export const notOwnData = (page) => page.locator('.tr-demo, .hp-banner--sample:has(strong:text-is("Sample data"))');

/**
 * What only a device with clients can show, chosen by the kernel side on 2027-01-01: a detection joined to the connection of
 * its frame, a device's name beside an address, and the steps of a listed and of a refused connection. Every line is checked
 * against the answers that the device gave to the page's own requests. QEMU gives out no leases, lists no connections and
 * refuses none, so there each part is reported with `t.notHere`: counted apart, never as passed, and a failure in a run with
 * UI_NEEDS_ALL=1 (hardware with clients). What the page shows without the part is still looked at, as a check of its own.
 * READ-ONLY. It is exported so that it can be run against made-up answers too; the runner calls only the default export.
 */
export async function withClients(t) {
  const { page, ok, go, vis, seen } = t;
  const text = async (loc) => ((await (typeof loc === 'string' ? page.locator(loc) : loc).first().innerText().catch(() => '')) ?? '').replace(/\s+/g, ' ').trim();
  // The newest answer of the device to each request of the page.
  const got = {};
  const keep = (r) => {
    const p = new URL(r.url()).pathname;
    if (!p.startsWith('/api/') || p === '/api/stream' || r.request().method() !== 'GET' || !r.ok()) return;
    let path = p; try { path = decodeURIComponent(p); } catch { /* kept as it came */ }
    got[path] = r.json().catch(() => null);
  };
  page.on('response', keep);
  const list = async (path, key) => { const v = (await got[path])?.[key]; return Array.isArray(v) ? v : []; };
  const lists = async () => ({ dets: await list('/api/detections', 'detections'), flows: await list('/api/flows', 'flows'), devices: await list('/api/devices', 'devices'), refused: await list('/api/lan-access', 'blocked') });
  const link = (id) => `${new URLSearchParams({ id })}`;
  const rows = page.locator('.tr-rows tbody tr');
  // A row of the list by its kind. One that the device no longer lists is left out: the answers kept here do not hold it.
  const kind = (word) => rows.filter({ has: page.locator('td:nth-child(2)', { hasText: word }), hasNotText: 'no longer listed' });
  const ends = /Answered|No answer seen|Blocked here|Dropped here|End not seen/;

  t.at = 'with clients: the frame of a detection';
  await go('/investigate/trace', 2500);
  let w = await lists();
  // As the page joins them (`sameTraffic`, store/journey.ts): protocol, both addresses and both ports, and the connection not newer.
  const l4 = (d) => (d.proto === 'tcp' || d.proto === 'udp') && Number.isInteger(d.src_port) && d.src_port > 0;
  const same = (d, f) => f.proto === d.proto && f.src_ip === d.src_ip && f.src_port === d.src_port && f.dst_ip === d.dst_ip && f.dst_port === d.dst_port && f.ts <= d.ts + 2;
  const framedIn = (x) => x.dets.find((d) => l4(d) && d.src_ip && x.flows.some((f) => same(d, f)));
  const shaped = w.dets.every((d) => (d.proto === undefined || typeof d.proto === 'string') && (d.src_port === undefined || (Number.isInteger(d.src_port) && d.src_port >= 0 && d.src_port <= 65535)));
  ok(shaped, `the frame of a detection: a protocol is a word and a source port a number wherever the device names them (${w.dets.filter(l4).length} of ${w.dets.length} detections name both)`);
  // A connection can end between two readings, so a join is looked for up to three times. Only what the page itself was told counts.
  let joined = false, tried = 0;
  for (let framed = framedIn(w); framed && !joined && tried < 3; tried++) {
    await go(`/investigate/trace?${link(framed.id)}`, 2500);
    const step = page.locator('.jt-row', { hasText: 'probably' }).first();
    const drawn = await seen(step, 8000);
    if (drawn) { await step.click(); await page.waitForTimeout(300); }
    const all = await text('main');
    w = await lists();
    const id = framed.id;
    if (w.dets.some((d) => d.id === id && framedIn({ dets: [d], flows: w.flows }))) {
      joined = true;
      ok(drawn && /A connection with the same protocol, addresses and ports is in the connection table\. The device does not say that it is the same traffic\./.test(all) && all.includes(`${framed.src_ip}:${framed.src_port}`) && /Inferred/i.test(all),
        `the frame of a detection: ${framed.id} is joined to the connection of its protocol and source port (${framed.proto} ${framed.src_ip}:${framed.src_port}), and the join is marked as the page's own conclusion`);
    } else framed = framedIn(w);
  }
  if (!joined) {
    t.notHere(tried
      ? `the frame of a detection: the connection of the frame ended between two readings, ${tried} time(s)`
      : `the frame of a detection: no listed connection has the protocol and the source port of a detection (${w.flows.length} connections listed)`);
    // Without such a connection the page must join none: the newest detection that names both is opened and read.
    const lone = [...w.dets].sort((a, b) => b.ts - a.ts).find((d) => l4(d) && d.src_ip);
    if (lone && !tried) {
      await go(`/investigate/trace?${link(lone.id)}`, 2500);
      const drawn = await seen(page.locator('.jn'), 8000), all = await text('main');
      w = await lists();
      if (!framedIn({ dets: w.dets.filter((d) => d.id === lone.id), flows: w.flows }))
        ok(drawn && !/same protocol, addresses and ports/.test(all), `the frame of a detection: ${lone.id} names a protocol and a source port, no listed connection has them, and the page joins none`);
    }
  }

  t.at = 'with clients: the name of a device';
  // The first of the five that a row has (`named`, store/deviceNames.ts). A lease names its device only for a record that is
  // not older than it, one second allowed (`holderAt`; the device's own rule is `explain_mac`). Another row says nothing of time.
  const nameOf = (r) => r && (r.label || r.mdns_name || r.hostname || r.mdns_model || r.model);
  const earlier = (r, at) => r.source === 'dhcp' && typeof r.first_seen === 'number' && at + 1 < r.first_seen;
  const local = (x) => [...x.dets].sort((a, b) => b.ts - a.ts).slice(0, 40).find((d) => d.src_ip && !d.src_device && !/^2[45]\d\./.test(d.src_ip) && nameOf(x.devices.find((r) => r.ip === d.src_ip)));
  await go('/detect/feed', 2500);
  w = await lists();
  const own = local(w);
  if (own) {
    const ip = own.src_ip;
    let row = w.devices.find((r) => r.ip === ip), name = nameOf(row), covered = !earlier(row, own.ts);
    const line = await text(page.locator('[aria-label="Detections"] article', { has: page.locator(`a[href$="${link(own.id)}"]`) }).locator('.pcard-note'));
    ok(covered ? line.startsWith(`${name} · ${ip} → `) : line.startsWith(`${ip} → `) && !line.includes(name),
      `the name of a device, Detect: ${own.id} ${covered ? 'has the name of the device that had its address then' : 'is older than the lease of its address and has the address alone'} (“${line.slice(0, 60)}”)`);

    await go(`/investigate/trace?${link(own.id)}`, 2500);
    w = await lists();
    row = w.devices.find((r) => r.ip === ip) ?? row; name = nameOf(row); covered = !earlier(row, own.ts);
    const box = page.locator('.jn').first();
    const drawn = await seen(box, 8000);
    if (drawn) { await box.click(); await page.waitForTimeout(300); }
    const label = await text(box), facts = await text('section[aria-label="Details"]');
    ok(drawn && (covered ? label.includes(name) && /Its name/.test(facts) : !label.includes(name) && /Who had it then/.test(facts) && /got it after this was recorded/.test(facts)),
      `the name of a device, the trace page: the box of the device ${covered ? 'has its name, and says what the name rests on' : 'has no name, and says that the address has a newer lease'} (“${label.slice(0, 40)}”)`);

    const id = `inc:heqk:${ip}`;
    await go(`/investigate/incident/?${link(id)}`, 2500);
    const opened = await seen(page.locator('.pro-sub', { hasText: 'related detection' }), 8000);
    w = await lists();
    row = w.devices.find((r) => r.ip === ip) ?? row; name = nameOf(row);
    // As the page decides it (`incidentSource`): with every detection of the incident held, by the oldest of them.
    const held = w.dets.filter((d) => d.src_ip === ip).map((d) => d.ts), count = (await got[`/api/incidents/${id}`])?.explanation?.evidence;
    const every = held.length > 0 && held.length >= count, old = every && earlier(row, Math.min(...held));
    const named = every ? !old : row.source !== 'dhcp';
    const head = await text('.pro-sub');
    ok(opened && Number.isInteger(count) && (named ? head.startsWith(`${name} · ${ip} · `) : head.startsWith(`${ip} · `) && !head.includes(name)) && (await vis(page.locator('[data-new-lease]'))) === old,
      `the name of a device, the incident: ${named ? 'named after the device' : old ? 'the address alone, and the page says that the address got a new lease' : 'the address alone'} (${held.length} of ${count} detections held; “${head.slice(0, 50)}”)`);
  } else {
    // Then no card may carry a name: the newest detection from a plain address shows that address and nothing before it.
    const plain = [...w.dets].sort((a, b) => b.ts - a.ts).slice(0, 40).find((d) => d.src_ip && !d.src_device && !/^2[45]\d\./.test(d.src_ip));
    t.notHere(`the name of a device: no detection comes from an address whose device has a name (${w.devices.length} devices, ${w.devices.filter((r) => r.source === 'dhcp').length} with a lease, ${w.dets.length} detections)`);
    if (plain) {
      const line = await text(page.locator('[aria-label="Detections"] article', { has: page.locator(`a[href$="${link(plain.id)}"]`) }).locator('.pcard-note'));
      ok(line.startsWith(`${plain.src_ip} → `), `the name of a device: with no name to give, the card of ${plain.id} starts with its address (“${line.slice(0, 40)}”)`);
    }
  }

  t.at = 'with clients: a listed and a refused connection';
  await go('/investigate/trace', 2500);
  w = await lists();
  const open = async (row) => {
    const listed = await seen(row, 8000);
    if (listed) { await row.locator('.tr-open').click(); await page.waitForTimeout(500); }
    return { listed, facts: await text('.tr-facts'), id: new URL(page.url()).searchParams.get('id') ?? '', boxes: await page.locator('.jn').count() };
  };
  if (w.flows.length) {
    const j = await open(kind('Connection').first());
    ok(j.listed && w.flows.some((f) => f.id === j.id) && /\d+ of \d+ steps seen/.test(j.facts) && ends.test(j.facts) && j.boxes >= 2 && !/DEMO DATA/.test(await text('main')),
      `a listed connection: ${j.id} opens with its steps and how it ended (${j.boxes} boxes; “${j.facts.slice(0, 80)}”)`);
    await go('/investigate/trace', 2500);
  } else {
    t.notHere('a listed connection: the device lists none');
    await seen(rows, 8000);
    ok(await kind('Connection').count() === 0, `a listed connection: with none listed by the device, the page shows none (${await rows.count()} rows in its list)`);
  }
  if (w.refused.length) {
    const j = await open(kind('Refusal').first());
    ok(j.listed && j.id.startsWith('refused:') && /Blocked here/.test(j.facts) && /2 of 2 steps seen/.test(j.facts) && j.boxes === 3,
      `a refused connection: ${j.id} ends at the decision, and both steps are what the device recorded (“${j.facts.slice(0, 80)}”)`);
  } else {
    t.notHere('a refused connection: the device has refused none');
    await seen(rows, 8000);
    ok(await kind('Refusal').count() === 0, `a refused connection: with none refused by the device, the page lists none (${await rows.count()} rows in its list)`);
  }
  page.off('response', keep);
}

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const text = async (sel) => (await page.locator(sel).first().innerText().catch(() => '')).replace(/\s+/g, ' ');
  const changed = [], listReads = [];
  page.on('request', (r) => { const p = new URL(r.url()).pathname; if (r.method() !== 'GET') changed.push(`${r.method()} ${p}`); if (p === '/api/detections') listReads.push(Date.now()); });
  // The list of refused connections, as the device answered the page's own request for it.
  let refusedList;
  page.on('response', (r) => { if (new URL(r.url()).pathname === '/api/lan-access') refusedList = r.json().catch(() => null); });
  // What the device's stream says to the page, kept for the last check.
  await page.addInitScript(() => { window.__said = []; const Real = window.EventSource; window.EventSource = class extends Real { constructor(...a) { super(...a); this.addEventListener('update', (e) => window.__said.push(e.data)); } }; });

  t.at = 'follow the packet: the attack is in the list';
  await go('/investigate/trace', 2500);
  ok(!(await vis(notOwnData(page))) && !/DEMO DATA/.test(await text('main')), 'follow the packet: the device\'s own traffic, no demo data');
  await page.fill('.tr-filters input', 'C2 port 4444');
  const found = await seen(page.locator('.tr-open'), 12000);
  ok(found, 'follow the packet: the blocked attack is offered');
  if (!found) return;

  t.at = 'follow the packet: the journey';
  await page.locator('.tr-open').first().click();
  await seen(page.locator('.jn'), 5000);
  const facts = await text('.tr-facts');
  ok(/Blocked here/.test(facts) && /2 of 2 steps seen/.test(facts), `follow the packet: it ends at the decision (“${facts.slice(0, 60)}…”)`);
  ok(await page.locator('.jn').count() === 3 && await page.locator('.jn--blocked').count() === 1 && !(await page.locator('.jn--destination').count()), 'follow the packet: device, gateway and rule are drawn, and no destination');
  ok(await vis(page.locator('.jn-sev.sev--high')), 'follow the packet: the rule shows the severity its record has');
  ok(/Live · updated/.test(await text('.tr-head')), 'follow the packet: marked as live');

  // The attacker is not a device of this network, and QEMU feeds the graph no traffic, so the honest answers are few:
  // nothing was looked up, nothing is held, or the record names no destination. A missing card, a card that keeps asking,
  // "did not answer" and "no longer holds" are faults.
  t.at = 'follow the packet: network history';
  const card = page.locator('[data-network-history]');
  const answered = await seen(card.locator('[data-address], p:has-text("No destination address was recorded")'), 12000);
  const history = await text('[data-network-history]');
  ok(answered && !/Asking the device|did not answer|no longer holds/.test(history), `follow the packet: the device answers the network history of this detection (“${history.slice(0, 120)}…”)`);

  t.at = 'follow the packet: linked evidence';
  await page.locator('.jn').first().click();
  const from = Date.now();
  await page.click('button:has-text("Show linked evidence")');
  const listed = await seen(page.locator('.jk-list'), 15000);
  const ms = Date.now() - from;
  const links = await text('.jk-list');
  ok(listed && /Linked directly/.test(links) && / fired on /.test(links) && /sent traffic to \d+\.\d+\.\d+\.\d+:\d+/.test(links), `follow the packet: the device's evidence graph links rules and targets (${ms} ms, not a CM5 number)`);

  // heqk's stream speaks with every score sample and names its newest detections each time, new or not. The page
  // reads the list again only for one that no earlier event named; its own poll comes once in 10 s, and one read
  // may still be on its way. Before this was held, it read the list with every event.
  t.at = 'follow the packet: the live stream';
  const ids = (events) => events.flatMap((e) => { try { return (JSON.parse(e).detections ?? []).map((d) => `${d.id}@${d.ts}`); } catch { return []; } });
  const before = await page.evaluate(() => window.__said.slice()), reads = listReads.length;
  await page.waitForTimeout(6000);
  const during = (await page.evaluate(() => window.__said.slice())).slice(before.length), known = new Set(ids(before));
  let fresh = 0;
  for (const e of during) { const n = ids([e]); if (n.some((x) => !known.has(x))) fresh++; for (const x of n) known.add(x); }
  const read = listReads.length - reads;
  ok(read <= fresh + 2, `follow the packet: the stream spoke ${during.length} times in 6 s, ${fresh} of them with a new detection, and the list was read ${read} time(s)`);
  // Only an access point refuses and records, so QEMU holds no row. What is proved here is the route and the shape of its answer.
  const blocked = (await refusedList)?.blocked;
  ok(Array.isArray(blocked), `follow the packet: the device answers with its list of refused connections (${Array.isArray(blocked) ? `${blocked.length} rows` : 'no list'})`);
  await withClients(t);
  ok(changed.length === 0, `follow the packet: nothing but reads${changed.length ? `: ${changed.join(', ')}` : ''}`);
}
