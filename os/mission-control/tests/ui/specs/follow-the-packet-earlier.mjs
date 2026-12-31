// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet": a record is named after a device only when that device had the address then (/investigate/trace,
// TraceApp.tsx, store/deviceNames.ts; docs/design/follow-the-packet.md).
// heqk lists the detections of before a restart again (mcstate.rs, push_restored), and after a restart it gives the addresses
// out anew, in the order in which the devices ask (dhcpd.rs, alloc_for). A lease row carries when the lease started.
//  - a detection older than the lease of the device at its address keeps the address, and the page says why;
//  - a detection since then has the device's name, with what the name rests on;
//  - the list of devices to choose from names the device that has the address now;
//  - two detections of the address are called one source's only when the lease covers both;
//  - the linked evidence, which the device builds from detections of any age, names the address only when all are covered;
//  - rows that are no leases tell nothing, and are read as before; every request is a GET.
export default async function (t) {
  const { page, ok, go } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const text = async (sel) => (await page.locator(sel).first().innerText().catch(() => '')).replace(/\s+/g, ' ');
  const details = () => text('section[aria-label="Details"]');
  const row = (word) => page.locator('.tr-rows tbody tr', { hasText: word });
  const now = Math.floor(Date.now() / 1000);
  const D = (o = {}) => ({ id: 'det:heqk:2', ts: now - 60, rule_id: 1200113, rule_msg: 'Port scan (DROP, framedrop)', category: 'port_scan', severity: 2, mitre: 'T1046', src_ip: '10.99.0.7', dst_ip: '10.99.0.1', dst_port: 22, confidence: 0.9, ...o });
  // Two hours ago, before the gateway restarted; and a minute ago. The same address both times.
  const OLD = [D({ id: 'det:heqk:1', ts: now - 7200, rule_id: 1200002, rule_msg: 'Telnet (PASS, signature)', category: 'signature', severity: 3, dst_ip: '203.0.113.9', dst_port: 23 }),
    // Before the restart too, and to the same place as the port scan.
    D({ id: 'det:heqk:0', ts: now - 7000, rule_id: 1200005, rule_msg: 'SSH (PASS, signature)', category: 'signature', severity: 3 })];
  let dets = [D(), ...OLD];
  // As heqk answers for an address (mcstate.rs, path_json): the device that has it now, and the places and rules of every
  // detection it keeps from that address, with no time on any of them.
  const linked = () => {
    const ip = 'ip:10.99.0.7', dev = 'dev-020000000051';
    const conns = [...new Set(dets.map((d) => `conn:${d.dst_ip}:${d.dst_port}`))], rules = [...new Map(dets.map((d) => [`rule:${d.rule_id}`, d.rule_msg.replace(/ \(.*/, '')]))];
    return { node: ip, incident: ip, node_count: 2 + conns.length + rules.length, edge_count: 1 + conns.length + rules.length,
      nodes: [{ id: ip, type: 'Device', label: '10.99.0.7' }, { id: dev, type: 'Interface', label: 'new-phone 02:00:00:00:00:51' },
        ...conns.map((id) => ({ id, type: 'Connection', label: id.slice(5) })), ...rules.map(([id, label]) => ({ id, type: 'Threat', label }))],
      edges: [{ src: dev, type: 'has_address', dst: ip }, ...conns.map((id) => ({ src: ip, type: 'connected_to', dst: id })), ...rules.map(([id]) => ({ src: id, type: 'detected_on', dst: ip }))] };
  };
  // As heqk writes a lease row: the lease of this phone started ten minutes ago.
  const LEASE = { id: 'dev-020000000051', ip: '10.99.0.7', mac: '02:00:00:00:00:51', first_seen: now - 600, last_seen: now, hostname: 'new-phone', source: 'dhcp', active: true };
  let devices = [LEASE];
  const asked = [];
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    asked.push(`${r.request().method()} ${p}`);
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
    if (p === '/api/flows') return r.fulfill(json({ flows: [], count: 0 }));
    if (p === '/api/detections') return r.fulfill(json({ detections: dets, count: dets.length }));
    if (p === '/api/devices') return r.fulfill(json({ count: devices.length, devices }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 0, incidents: [] }));
    if (p === '/api/evidence/graph') return r.fulfill(new URL(r.request().url()).searchParams.get('node') === 'ip:10.99.0.7' ? json(linked()) : json({ error: 'no such node' }, 404));
    return r.fulfill(json({}, 404));
  });
  const open = async (word) => { await go('/investigate/trace', 1800); await row(word).locator('.tr-open').click(); await page.waitForTimeout(300); await page.locator('.jn').first().click(); await page.waitForTimeout(300); };

  t.at = 'earlier: the list';
  await go('/investigate/trace', 1800);
  const older = (await row('Telnet').textContent()) ?? '', newer = (await row('Port scan').textContent()) ?? '';
  ok(await page.locator('.tr-rows tbody tr').count() === 3 && /10\.99\.0\.7/.test(older) && !/new-phone/.test(older), 'the list: a detection from before the lease stands under its address, not under the device that has it now');
  ok(/new-phone/.test(newer), 'the list: a detection since the lease started stands under the device\'s name');
  ok((await page.locator('.tr-filters select option').allTextContents()).includes('new-phone'), 'the devices to choose from: the device that has the address now, by its name');

  t.at = 'earlier: the older detection';
  await open('Telnet');
  const box = await text('.jn');
  ok(/10\.99\.0\.7/.test(box) && !/new-phone/.test(await text('main')), `before the lease: the device's box shows the address, and the name is nowhere on the page (“${box.slice(0, 40)}”)`);
  const why = await details();
  ok(/Who had it then Not known\. The device that has this address now got it after this was recorded\./.test(why) && !/Its name/.test(why), 'before the lease: the page says that it is not known who had the address, and why');
  await t.shot('older', true);

  t.at = 'earlier: the newer detection';
  await open('Port scan');
  const named = await details();
  ok(/new-phone/.test(await text('.jn')) && /Its name Sent by the device when it asked for an address\. Not checked\./.test(named) && !/Who had it then/.test(named), 'since the lease started: the device\'s name, and what it rests on');

  t.at = 'earlier: two detections of the address';
  const rel = await text('section[aria-label="Related"]');
  ok(/SSH/.test(rel) && /Same address, destination and port\. Whether it was the same device is not known: the address got a new lease after the older record\./.test(rel) && !/Same source/.test(rel),
    `related: a detection from before the lease is of the same address, and not called the same source (“${rel.slice(0, 60)}”)`);

  t.at = 'earlier: linked evidence';
  const links = async () => { await page.click('button:has-text("Show linked evidence")'); await page.waitForTimeout(500); return (await page.locator('.jk-link').allInnerTexts()).map((x) => x.replace(/\s+/g, ' ')); };
  const mixed = await links();
  ok(mixed.includes('Telnet fired on 10.99.0.7') && mixed.includes('Port scan fired on 10.99.0.7') && !mixed.some((l) => /fired on new-phone|^new-phone sent/.test(l)),
    `linked evidence: links from before the lease stand under the address, not under the device that has it now (${mixed.length} links)`);
  ok(mixed.includes('new-phone 02:00:00:00:00:51 has address 10.99.0.7'), 'linked evidence: the device that has the address now is still shown, as the device reports it');
  ok(/10\.99\.0\.7: the device that has this address now got it after the oldest detection from it, so these links can be another device's\./.test(await text('.jk')), 'linked evidence: the page says why the address has no name there');
  await t.shot('linked', true);

  t.at = 'earlier: rows that are no leases';
  // A gateway that is no access point lists the addresses it saw, without a lease: when it first saw one tells nothing.
  const { source: _s, ...seen } = LEASE;
  devices = [seen];
  await go('/investigate/trace', 1800);
  ok(/new-phone/.test((await row('Telnet').textContent()) ?? ''), 'a row that is no lease: read as before');

  t.at = 'earlier: all detections since the lease';
  devices = [LEASE]; dets = [D()];
  await open('Port scan');
  const covered = await links();
  ok(covered.includes('Port scan fired on new-phone') && !/got it after the oldest detection/.test(await text('.jk')), 'linked evidence: when every detection from the address is since the lease, it has the device\'s name');
  ok(/No other detection and no connection matches this one\./.test(await text('section[aria-label="Related"]')), 'related: nothing is listed when no other detection matches');

  const wrote = asked.filter((a) => !a.startsWith('GET '));
  ok(wrote.length === 0, `read-only: every request is a GET (${wrote.join(', ') || 'none written'})`);
}
