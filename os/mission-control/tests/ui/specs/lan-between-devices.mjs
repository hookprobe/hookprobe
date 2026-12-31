// Protect → Enforcement, "Traffic between your own devices": the counts of /api/health `lan_relay` and `lan_ports`
// (http.rs, lanrelay.rs, lanport.rs). What the device does not report is never shown as zero.
export default async function (t) {
  const { page, ok, go, vis } = t;
  let health = {};
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  await page.route('**/api/**', (r) => (new URL(r.request().url()).pathname === '/api/health'
    ? r.fulfill(json({ substrate: 'heqk', mode: 'standalone', ...health })) : r.fulfill(json({}, 404))));
  const card = page.locator('section[aria-label="Traffic between your own devices"]');
  const open = async (h) => { health = h; await go('/protect/firewall', 1200); await page.click('.tab:has-text("Enforcement")'); await page.waitForTimeout(200); };
  const value = (label) => card.locator('.prow', { hasText: label }).locator('span').last().textContent();
  const relay = { relayed: 1234, refused_policy: 0, refused_not_leased: 2, discovery_copies: 56, discovery_rate_limited: 7 };

  await open({ lan_relay: relay, lan_ports: { wired_now: 77, wired_learned: 5, refused_station_mac: 3, moved_to_wifi: 4, replaced: 0, not_ours: 0 } });
  ok(await value('address in use on the Wi-Fi') === '3' && await value('Moved from the cable') === '4', 'the two counts of the cable, each in its own row');
  ok(await vis(card.locator('text=copied hardware address, and it can also be a computer')), 'a refusal is not called an attack: both causes are named');
  ok(await value('Refused by policy') === '0' && await value('address not given to the sender') === '2', 'the three rows of before are unchanged');
  ok(await value('find each other') === '56' && await value('too many from one device') === '7', 'messages with which devices find each other: passed on, and not passed on');
  ok(!(await card.textContent()).includes('77'), 'devices "on the cable now" are not shown: an unplugged one stays in that count');

  await open({ lan_relay: relay });
  ok(await value('address in use on the Wi-Fi') === 'not reported' && await value('Moved from the cable') === 'not reported' && await value('Refused by policy') === '0', 'a device without lan_ports: "not reported", never zero');

  await open({ lan_relay: { relayed: 1 }, lan_ports: {} });
  ok(await value('find each other') === 'not reported' && await value('too many from one device') === 'not reported', 'the same for a device that does not report the messages');
}
