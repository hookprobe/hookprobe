// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Live leg of "Follow the packet" (/investigate/trace; docs/design/follow-the-packet.md), run by os/kernel/tools/mc-e2e.sh
// against heqk after it has attacked the device on port 4444. READ-ONLY: the page only reads.
// It proves what mocked answers cannot: that the kernel's own rows, evidence graph and network history have the shape the page reads.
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
  ok(!(await vis(page.locator('.hp-banner--sample'))) && !/DEMO DATA/.test(await text('main')), 'follow the packet: the device\'s own traffic, no demo data');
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
  ok(changed.length === 0, `follow the packet: nothing but reads${changed.length ? `: ${changed.join(', ')}` : ''}`);
}
