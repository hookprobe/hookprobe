// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet": a detection is joined to the connection of the frame that raised it (/investigate/trace, TraceApp.tsx,
// store/journey.ts `frameOf`; docs/design/follow-the-packet.md, twentieth pass).
// heqk writes the protocol of that frame on a detection, and its source port when the record is about the frame's sender
// (events.rs, push_hit; mcstate.rs). A missing key is not said. A row of the connection table is one for each port of a device.
//  - protocol and port said: the row of that port is joined, not the one closest in time, and the join stays the page's own;
//  - TCP and no port: no connection is joined, and the page says why;
//  - a ping is joined to a ping;
//  - nothing said: by address and port, as before;
//  - every request is a GET.
export default async function (t) {
  const { page, ok, go } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const all = async () => ((await page.locator('main').textContent()) ?? '').replace(/\s+/g, ' ');
  const details = async () => ((await page.locator('section[aria-label="Details"]').first().textContent().catch(() => '')) ?? '').replace(/\s+/g, ' ');
  const row = (word) => page.locator('.tr-rows tbody tr', { hasText: word });
  const now = Math.floor(Date.now() / 1000);
  const D = (id, msg, o = {}) => ({ id: `det:heqk:${id}`, ts: now - 60, rule_id: 1200000 + id, rule_msg: `${msg} (PASS, signature)`, category: 'signature', severity: 3, mitre: '', src_ip: '10.99.0.7', dst_ip: '203.0.113.9', dst_port: 23, confidence: 0.5, ...o });
  const F = (slot, o = {}) => ({ id: `flow:heqk:${slot}:${slot}`, ts: now - 300, src_ip: '10.99.0.7', src_port: 51000, dst_ip: '203.0.113.9', dst_port: 23, proto: 'tcp', conn_state: 'active', orig_bytes: 900, resp_bytes: 400, ...o });
  // Three connections of one device to one place. The one that began last is not the one the frame came from.
  const flows = [F(1), F(2, { src_port: 51001, ts: now - 61 }), F(3, { src_port: 51002, ts: now - 200 }), F(4, { proto: 'icmp', src_port: 0, dst_ip: '203.0.113.50', dst_port: 0, ts: now - 90 })];
  const dets = [D(1, 'Telnet', { proto: 'tcp', src_port: 51000 }), D(2, 'Cleartext login', { proto: 'tcp' }), D(3, 'Old protocol'), D(4, 'Ping sweep', { proto: 'icmp', dst_ip: '203.0.113.50', dst_port: 0 })];
  const devices = [{ id: 'dev-020000000051', ip: '10.99.0.7', mac: '02:00:00:00:00:51', first_seen: now - 86400, last_seen: now, hostname: 'laptop', source: 'dhcp', active: true }];
  const asked = [];
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    asked.push(`${r.request().method()} ${p}`);
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
    if (p === '/api/flows') return r.fulfill(json({ flows, count: flows.length }));
    if (p === '/api/detections') return r.fulfill(json({ detections: dets, count: dets.length }));
    if (p === '/api/devices') return r.fulfill(json({ count: devices.length, devices }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 0, incidents: [] }));
    return r.fulfill(json({}, 404));
  });
  const open = async (word) => { await go('/investigate/trace', 1800); await row(word).locator('.tr-open').click(); await page.waitForTimeout(400); };
  // The step that this page concludes: its sentence is shown when the step is chosen on the timeline.
  const joined = async () => { await page.locator('.jt-row', { hasText: 'probably' }).first().click(); await page.waitForTimeout(300); return all(); };

  t.at = 'frame: protocol and port said';
  await open('Telnet');
  let text = await joined();
  ok(/A connection with the same protocol, addresses and ports is in the connection table\. The device does not say that it is the same traffic\./.test(text), 'protocol and port said: the page says what the join rests on, and that the device does not link the two');
  ok(!/closest in time/.test(text) && /10\.99\.0\.7:51000/.test(text) && !/10\.99\.0\.7:51001/.test(text), 'protocol and port said: the row of that port is joined, not the connection that began last');
  ok(/Inferred/i.test(text), 'protocol and port said: the join is still marked as the page\'s own conclusion');
  await page.locator('.jn', { hasText: 'Telnet' }).first().click();
  await page.waitForTimeout(300);
  const facts = await details();
  ok(/Protocol\s*tcp/.test(facts) && /Source port\s*51000/.test(facts), `the detection's box shows the protocol and the source port that the record names (“${facts.slice(0, 90)}”)`);
  await t.shot('joined', true);

  t.at = 'frame: tcp and no port';
  await open('Cleartext login');
  text = await all();
  ok(/It names the protocol and no source port, so the page cannot tell which connection it was\./.test(text), 'TCP and no port: the page says that it cannot tell which connection it was');
  ok(await page.locator('.jt-row', { hasText: 'probably' }).count() === 0, 'TCP and no port: no connection is joined, although three go to the same place');

  t.at = 'frame: a ping';
  await open('Ping sweep');
  text = await joined();
  ok(/A ping from the same device to the same address is in the connection table\./.test(text), 'a ping: joined to the ping to that address');

  t.at = 'frame: nothing said';
  await open('Old protocol');
  text = await joined();
  ok(/A connection from the same device to the same address and port is in the connection table \(3 match; the closest in time is shown\)\./.test(text), 'nothing said: joined by address and port, the closest in time, as before');

  ok(asked.length > 0 && asked.every((a) => a.startsWith('GET ')), 'every request is a GET');
}
