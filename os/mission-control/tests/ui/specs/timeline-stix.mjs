// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The timeline's fourth export format, STIX 2.1 (TimelineApp.tsx, store/stix.ts; docs/design/stix-export.md).
// A STIX file is made to be handed to somebody else, so it holds incidents and detections with their addresses and nothing more.
//  - the file holds every record that the rows shown stand for: an incident, and each held detection of a line's rule and source;
//  - a detection is what was seen (traffic and addresses), its rule as a reference, and its technique as a sighting;
//  - never in the file: a device's name or hardware address, a number that stands for an IPv6 source, another kind of event;
//  - left out and said: a record from before the device's clock was set, and a detection that names no address;
//  - the export asks the device nothing new, and sample data is not written.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const text = async (loc) => (await (typeof loc === 'string' ? page.locator(loc) : loc).first().innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
  // The id of an address as Node's own SHA-1 gives it (the namespace of STIX 2.1 for such ids).
  const v5 = (name) => {
    const h = createHash('sha1').update(Buffer.from('00abedb4aa42466c9c01fed23315a9b7', 'hex')).update(name).digest().subarray(0, 16);
    h[6] = (h[6] & 0x0f) | 0x50; h[8] = (h[8] & 0x3f) | 0x80;
    const x = h.toString('hex');
    return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
  };
  let clock = Math.floor(Date.now() / 1000), offline = false;
  const det = (n, ago, ip, o = {}) => ({ id: `det:heqk:${n}`, ts: clock - ago, rule_id: 1200000 + n, rule_msg: `Telnet ${n}`, category: 'signature', severity: 2, mitre: 'T1046',
    src_ip: ip, dst_ip: '203.0.113.9', dst_port: 23, confidence: 0.9, proto: 'tcp', src_port: 51000 + n, ...o });
  const inc = (ip, n, ago) => ({ id: `inc:heqk:${ip}`, ts: clock - ago, title: `Telnet from ${ip} (${n} detections)`, device_ip: ip, priority: 'Medium', status: 'open', threat_score: 0.6 });
  let dets = [], devices = [], list = [];
  const world = () => {
    devices = [{ id: 'dev-020000000051', ip: '10.99.0.7', mac: '02:00:00:00:00:51', first_seen: clock - 600, last_seen: clock, hostname: 'laptop', source: 'dhcp', active: true }];
    dets = [
      det(1, 20, '10.99.0.7'),
      det(2, 300, '10.99.0.7', { rule_id: 1200001 }),                       // the same rule and source as the line above it: no line of its own
      det(3, 40, '248.0.0.3', { src_device: '02:00:00:00:00:77', mitre: '', proto: 'udp', dst_ip: '198.51.100.5', dst_port: 443, src_port: undefined }),
      det(4, 50, '', { dst_ip: '', dst_port: 0, mitre: '', rule_msg: 'Deauth flood' }),   // a radio event: no address at all
      det(5, 0, '10.99.0.7', { ts: 4000 }),                                 // recorded before the clock was set
      det(6, 60, '10.99.0.8', { mitre: 'T1498.001' }),
    ];
    list = [inc('10.99.0.7', 3, 20), inc('248.0.0.3', 1, 40)];
  };
  const asked = [];
  let saved = 0;
  page.on('download', () => { saved++; });
  await page.addInitScript(() => { window.EventSource = class extends EventTarget { static CLOSED = 2; readyState = 1; close() {} }; });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    asked.push(`${r.request().method()} ${p}`);
    if (offline) return r.fulfill(json({}, 404));
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
    if (p === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], denied: {} }));
    if (p === '/api/detections') return r.fulfill(json({ count: dets.length, detections: dets }));
    if (p === '/api/devices') return r.fulfill(json({ count: devices.length, devices }));
    if (p === '/api/engines') return r.fulfill(json({ engines: [] }));
    if (p === '/api/incidents') return r.fulfill(json({ count: list.length, incidents: list }));
    return r.fulfill(json({}, 404));
  });
  const formats = page.locator('[aria-label="Format"] .l0-chip'), button = page.locator('aside[aria-label="Export"] .hp-btn--primary');
  const status = page.locator('aside[aria-label="Export"] [role="status"]'), note = page.locator('[data-stix-note]');
  const file = async () => {
    const [d] = await Promise.all([page.waitForEvent('download'), button.click()]);
    return { name: d.suggestedFilename(), body: readFileSync(await d.path(), 'utf8') };
  };
  const of = (b, type) => b.objects.filter((o) => o.type === type);
  const record = (b, id) => of(b, 'observed-data').find((o) => o.external_references.some((e) => e.external_id === id));

  t.at = 'STIX: the format is offered';
  world();
  await go('/observe/events', 1500);
  await seen(page.locator('.tl-item', { hasText: 'Telnet 1' }), 8000);
  ok((await formats.allInnerTexts()).join(' | ') === 'CSV | JSON | STIX 2.1 | Print / PDF', `the formats are CSV, JSON, STIX 2.1 and print (“${(await formats.allInnerTexts()).join(' | ')}”)`);
  ok(/^Export 8 events · CSV$/.test(await text(button)) && !(await vis(note)), `with CSV the button counts every event and no note about STIX stands there (“${await text(button)}”)`);
  ok((await text('.tl')).includes('laptop · 10.99.0.7'), 'the timeline itself names the laptop, so the name was there to be written');
  await formats.filter({ hasText: 'STIX 2.1' }).click();
  ok(/^Export 7 security events · STIX 2\.1$/.test(await text(button)), `with STIX the button counts the incidents and the lines of detections (“${await text(button)}”)`);
  ok(/handing incidents and detections to somebody else/.test(await text(note)) && /no device names/.test(await text(note)), `a sentence says what the file holds and what it leaves out (“${await text(note)}”)`);

  t.at = 'STIX: the file';
  const before = asked.length;
  const f = await file(), b = JSON.parse(f.body), all = f.body;
  // The page's own polling goes on meanwhile. The export must ask for nothing that the page had not asked for before.
  const fresh = asked.slice(before).filter((a) => !asked.slice(0, before).includes(a));
  ok(fresh.length === 0, `the export asks the device nothing new: the file is made from what the timeline holds${fresh.length ? ` (${fresh.join(', ')})` : ''}`);
  ok(/^hookprobe-timeline-\d{4}-\d\d-\d\d-stix\.json$/.test(f.name) && b.type === 'bundle' && /^bundle--/.test(b.id) && !('spec_version' in b), `the file is a STIX bundle (${f.name})`);
  ok(await text(status) === "Downloaded 2 incidents and 4 detections as STIX 2.1. Not in the file: 1 from before the device's clock was set, 1 without an address.",
    `the page says what is in the file and what is not (“${await text(status)}”)`);
  if (t.shot) await t.shot('export', false);
  ok(of(b, 'incident').length === 2 && of(b, 'observed-data').length === 4 && of(b, 'identity').length === 1 && of(b, 'identity')[0].identity_class === 'system',
    `2 incidents, 4 detections and the device as their maker (${of(b, 'incident').length}, ${of(b, 'observed-data').length}, ${of(b, 'identity').length})`);
  ok(!!record(b, 'det:heqk:2') && !record(b, 'det:heqk:5') && !record(b, 'det:heqk:4'),
    'the older detection of the same rule and source is in the file though it has no line; the one without a time and the one without an address are not');

  const ids = new Set(b.objects.map((o) => o.id)), loose = [], shape = [];
  for (const o of b.objects) {
    const observable = ['ipv4-addr', 'ipv6-addr', 'network-traffic'].includes(o.type);
    if (o.spec_version !== '2.1' || !o.id.startsWith(`${o.type}--`)) shape.push(o.id);
    if (!observable && !(/T\d\d:\d\d:\d\d\.\d{3}Z$/.test(o.created) && /T\d\d:\d\d:\d\d\.\d{3}Z$/.test(o.modified))) shape.push(`${o.id} time`);
    if (!observable && o.type !== 'identity' && o.created_by_ref !== of(b, 'identity')[0].id) shape.push(`${o.id} maker`);
    for (const [k, v] of Object.entries(o)) if (k.endsWith('_ref') || k.endsWith('_refs')) for (const r of [v].flat()) if (!ids.has(r)) loose.push(`${o.type}.${k}`);
  }
  ok(ids.size === b.objects.length && shape.length === 0 && loose.length === 0, `every object says its type and version, ids are one of a kind, and every reference leads to an object in the file (${b.objects.length} objects${shape.concat(loose).length ? `; ${shape.concat(loose).join(', ')}` : ''})`);

  t.at = 'STIX: a detection';
  const one = record(b, 'det:heqk:1'), src = b.objects.find((o) => o.value === '10.99.0.7'), dst = b.objects.find((o) => o.value === '203.0.113.9');
  const flow = b.objects.find((o) => o.type === 'network-traffic' && one.object_refs.includes(o.id));
  ok(src.type === 'ipv4-addr' && src.id === `ipv4-addr--${v5('{"value":"10.99.0.7"}')}`, `an address has the id that the standard derives from its value, so two files name it alike (${src.id})`);
  ok(flow.src_ref === src.id && flow.dst_ref === dst.id && flow.src_port === 51001 && flow.dst_port === 23 && flow.protocols.join() === 'ipv4,tcp' && one.number_observed === 1 && one.first_observed === new Date((clock - 20) * 1000).toISOString(),
    `what was seen: the traffic with both addresses, both ports and the protocol, once, at the time of the record (${flow.protocols.join('/')} ${flow.src_port} → ${flow.dst_port})`);
  ok(one.external_references[0].source_name === 'HookProbe OS rule' && one.external_references[0].external_id === '1200001' && one.external_references[0].description === 'Telnet 1' && one.labels.join() === 'signature,severity-high' && one.confidence === 90,
    `which rule it was: its number and words as a reference, category and severity as labels, confidence as 0 to 100 (${one.labels.join(', ')}; ${one.confidence})`);
  const sight = of(b, 'sighting').find((s) => s.observed_data_refs.includes(one.id)), technique = sight && b.objects.find((o) => o.id === sight.sighting_of_ref);
  ok(!!technique && technique.type === 'attack-pattern' && technique.name === 'Network Service Discovery' && technique.external_references[0].source_name === 'mitre-attack' && technique.external_references[0].external_id === 'T1046' && sight.count === 1 && sight.where_sighted_refs[0] === of(b, 'identity')[0].id,
    `its technique is a sighting by this device, with the record as evidence (${technique?.name})`);
  ok(of(b, 'attack-pattern').length === 2 && of(b, 'sighting').length === 3, `two techniques for three detections that name one; a rule without a technique gets none (${of(b, 'attack-pattern').length}, ${of(b, 'sighting').length})`);

  t.at = 'STIX: never written';
  const six = record(b, 'det:heqk:3'), sixFlow = b.objects.find((o) => o.type === 'network-traffic' && six.object_refs.includes(o.id));
  ok(!('src_ref' in sixFlow) && sixFlow.protocols.join() === 'ipv4,udp' && !('src_port' in sixFlow) && !of(b, 'sighting').some((s) => s.observed_data_refs.includes(six.id)),
    'a source that is the device\'s own number for an IPv6 device is not written as an address: the traffic has a destination only');
  const kept = ['laptop', '02:00:00:00:00:51', '02:00:00:00:00:77', '248.0.0.3', 'mac-addr', 'New device joined'].filter((w) => all.includes(w));
  ok(kept.length === 0, `no device name, no hardware address, no stand-in number and no other kind of event is in the file${kept.length ? ` (found: ${kept.join(', ')})` : ''}`);

  t.at = 'STIX: an incident';
  const mine = of(b, 'incident').find((i) => i.name === 'Telnet from 10.99.0.7 (3 detections)'), other = of(b, 'incident').find((i) => i !== mine);
  const links = (i) => of(b, 'relationship').filter((r) => r.source_ref === i.id && r.relationship_type === 'related-to').map((r) => r.target_ref).sort();
  ok(!!mine && mine.description === 'Medium priority, open. The device counts 3 detections; 2 are in this file.' && links(mine).join() === [one.id, record(b, 'det:heqk:2').id].sort().join(),
    `an incident has the device's title, says how many of its detections are in the file, and leads to each of them (“${mine?.description}”)`);
  ok(other.name === 'Telnet from IPv6-only device no. 3 (1 detections)' && links(other).join() === six.id, `an incident of such a source is named in words, and still leads to its detection (“${other.name}”)`);

  t.at = 'STIX: the rows shown decide';
  await page.fill('#timeline-find', 'Telnet 6');
  await page.waitForTimeout(300);
  ok(/^Export 1 security event · STIX 2\.1$/.test(await text(button)), `the button follows the search (“${await text(button)}”)`);
  const g = JSON.parse((await file()).body);
  ok(of(g, 'incident').length === 0 && of(g, 'observed-data').length === 1 && !!record(g, 'det:heqk:6') && await text(status) === 'Downloaded 0 incidents and 1 detection as STIX 2.1.',
    `the file holds what the rows shown stand for, and nothing else (“${await text(status)}”)`);
  ok(g.objects.find((o) => o.value === '203.0.113.9').id === dst.id && g.id !== b.id && record(g, 'det:heqk:6').id !== record(b, 'det:heqk:6').id,
    'in a second file the address has the same id, and the bundle and the record have new ones');
  await page.fill('#timeline-find', '');
  await page.locator('[aria-label="Show"] .l0-chip', { hasText: 'Devices' }).click();
  await page.waitForTimeout(300);
  ok(/^Export 0 security events · STIX 2\.1$/.test(await text(button)) && await button.isDisabled(), `with only devices shown there is nothing for STIX, and the button is off (“${await text(button)}”)`);
  await formats.filter({ hasText: 'CSV' }).click();
  const csv = await file();
  ok(/^Export 1 event · CSV$/.test(await text(button)) && /^\ufefftime,category,title,detail,evidence\n/.test(csv.body) && /\.csv$/.test(csv.name), `CSV is as it was (“${await text(button)}”)`);

  t.at = 'STIX: nothing to write';
  // The device's clock is not set: every time is seconds since it started, and no record can be given a UTC time.
  clock = 20000; world();
  await go('/observe/events', 1500);
  await seen(page.locator('.tl-item', { hasText: 'Telnet 1' }), 8000);
  await formats.filter({ hasText: 'STIX 2.1' }).click();
  const had = saved;
  await button.click();
  await page.waitForFunction(() => /Nothing to write/.test(document.querySelector('aside[aria-label="Export"] [role="status"]')?.textContent ?? ''), null, { timeout: 5000 }).catch(() => {});
  ok(saved === had && /^Nothing to write as STIX 2\.1: \d+ from before the device's clock was set/.test(await text(status)), `no file is saved when no record has a real time, and the page says why (“${await text(status)}”)`);

  t.at = 'STIX: sample data';
  offline = true;
  await go('/observe/events', 1500);
  await seen(page.locator('.tl-item'), 8000);
  await formats.filter({ hasText: 'STIX 2.1' }).click();
  ok(await text(note) === 'Sample data is not written as STIX.' && await button.isDisabled(), `sample data is not written as STIX: the button is off and a sentence says so (“${await text(note)}”)`);
  ok(asked.every((a) => a.startsWith('GET ')), 'every request is a GET');
}
