// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Live leg of "Follow the packet" (/investigate/trace; docs/design/follow-the-packet.md), run by os/kernel/tools/mc-e2e.sh
// against heqk after it has attacked the device on port 4444. READ-ONLY: the page only reads.
// It proves what mocked answers cannot: that the kernel's own rows, evidence graph and network history have the shape the page reads.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const text = async (sel) => (await page.locator(sel).first().innerText().catch(() => '')).replace(/\s+/g, ' ');
  const changed = [];
  page.on('request', (r) => { if (r.method() !== 'GET') changed.push(`${r.method()} ${new URL(r.url()).pathname}`); });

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
  ok(changed.length === 0, `follow the packet: nothing but reads${changed.length ? `: ${changed.join(', ')}` : ''}`);
}
