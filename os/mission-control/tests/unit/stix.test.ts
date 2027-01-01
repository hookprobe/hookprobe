// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/stix.ts: incidents and detections as a STIX 2.1 bundle (docs/design/stix-export.md).
// The required properties below are those of the OASIS JSON schemas (cti-stix2-json-schemas), read on 2027-01-01.
// The schemas themselves are not in this repository: the run against them is recorded in the design note.
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { sha1, stixBundle, uuid4, uuid5, type StixObject } from '../../src/store/stix.ts';

const T = 1_800_000_000;
const NS = '00abedb4-aa42-466c-9c01-fed23315a9b7';
const ISO = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;
const ID = /^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

const det = (n: number, o: Record<string, unknown> = {}) => ({
  id: `det:heqk:${n}`, ts: T - n * 60, rule_id: 1200000 + n, rule_msg: `Telnet attempt ${n}`, category: 'signature', severity: 2, mitre: 'T1046',
  src_ip: '10.99.0.7', dst_ip: '203.0.113.9', dst_port: 23, confidence: 0.9, proto: 'tcp', src_port: 51000 + n, ...o,
});
const inc = (ip: string, o: Record<string, unknown> = {}) => ({ id: `inc:heqk:${ip}`, ts: T - 60, title: `Telnet attempt from ${ip} (2 detections)`, device_ip: ip, priority: 'Medium', status: 'open', threat_score: 0.6, ...o });
const build = (detections: unknown[], incidents: unknown[] = []) => stixBundle({
  detections: detections as never, incidents: incidents as never, now: T, unsynced: (ts) => ts < 1_600_000_000,
  random: (n) => new Uint8Array(randomBytes(n)), techniqueName: (id) => (id === 'T1046' ? 'Network Service Discovery' : id),
});
const of = (objects: StixObject[], type: string) => objects.filter((o) => o.type === type);
/** The id as Node's own SHA-1 gives it, so the page's hash is not checked against itself. */
const v5 = (name: string) => {
  const h = createHash('sha1').update(Buffer.from(NS.replace(/-/g, ''), 'hex')).update(name).digest().subarray(0, 16);
  h[6] = (h[6] & 0x0f) | 0x50; h[8] = (h[8] & 0x3f) | 0x80;
  const x = h.toString('hex');
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
};

test('the hash and the two kinds of id: as Node computes them, and as the reference implementation expects', () => {
  for (const n of [0, 1, 3, 55, 56, 63, 64, 65, 119, 120, 1000]) {
    const m = new Uint8Array(n).map((_, i) => (i * 31 + 7) & 255);
    assert.equal(Buffer.from(sha1(m)).toString('hex'), createHash('sha1').update(m).digest('hex'), `${n} bytes`);
  }
  // RFC 4122, the DNS namespace: the value Python's documentation gives for python.org.
  assert.equal(uuid5('6ba7b810-9dad-11d1-80b4-00c04fd430c8', 'python.org'), '886313e1-3b8a-5372-9b90-0c9aee199e5d');
  // The pair that the OASIS library's own test expects for a registry key (cti-python-stix2, test_deterministic_ids.py).
  assert.equal(uuid5(NS, '{"values":[{"data":"qwerty","name":"Foo"},{"data":"42","name":"Bar"}]}'), '36594eba-bcc7-5014-9835-0e154264e588');
  assert.equal(uuid4(new Uint8Array(16).fill(255)), 'ffffffff-ffff-4fff-bfff-ffffffffffff');
});

test('a detection: what was seen, which rule it was, and the technique as a sighting', () => {
  const { bundle, counts } = build([det(1)]);
  assert.deepEqual(counts, { incidents: 0, detections: 1, noTime: 0, noAddress: 0 });
  assert.deepEqual(Object.keys(bundle), ['type', 'id', 'objects']);
  assert.equal(bundle.type, 'bundle');
  assert.match(bundle.id, /^bundle--/);
  const o = bundle.objects, [maker] = of(o, 'identity');
  assert.equal(o[0], maker);
  assert.deepEqual([maker.name, maker.identity_class], ['HookProbe OS device', 'system']);

  const src = o.find((x) => x.value === '10.99.0.7')!, dst = o.find((x) => x.value === '203.0.113.9')!;
  assert.deepEqual([src.type, src.id], ['ipv4-addr', `ipv4-addr--${v5('{"value":"10.99.0.7"}')}`]);
  assert.equal(dst.id, `ipv4-addr--${v5('{"value":"203.0.113.9"}')}`);

  const [flow] = of(o, 'network-traffic');
  assert.deepEqual([flow.protocols, flow.src_ref, flow.dst_ref, flow.src_port, flow.dst_port], [['ipv4', 'tcp'], src.id, dst.id, 51001, 23]);
  // The id-contributing properties of network-traffic, with sorted keys and no spaces, as the standard's library hashes them.
  assert.equal(flow.id, `network-traffic--${v5(`{"dst_port":23,"dst_ref":"${dst.id}","protocols":["ipv4","tcp"],"src_port":51001,"src_ref":"${src.id}"}`)}`);

  const [seen] = of(o, 'observed-data'), at = new Date((T - 60) * 1000).toISOString();
  assert.deepEqual([seen.first_observed, seen.last_observed, seen.number_observed, seen.created, seen.modified], [at, at, 1, at, at]);
  assert.deepEqual(seen.object_refs, [flow.id, src.id, dst.id]);
  assert.deepEqual(seen.labels, ['signature', 'severity-high']);
  assert.equal(seen.confidence, 90);
  assert.deepEqual(seen.external_references, [
    { source_name: 'HookProbe OS rule', external_id: '1200001', description: 'Telnet attempt 1' },
    { source_name: 'HookProbe OS record', external_id: 'det:heqk:1' },
  ]);

  const [technique] = of(o, 'attack-pattern'), [sighting] = of(o, 'sighting');
  assert.equal(technique.name, 'Network Service Discovery');
  assert.deepEqual(technique.external_references, [{ source_name: 'mitre-attack', external_id: 'T1046', url: 'https://attack.mitre.org/techniques/T1046/' }]);
  assert.deepEqual([sighting.sighting_of_ref, sighting.observed_data_refs, sighting.where_sighted_refs], [technique.id, [seen.id], [maker.id]]);
  assert.deepEqual([sighting.first_seen, sighting.last_seen, sighting.count, sighting.confidence, sighting.description], [at, at, 1, 90, 'Telnet attempt 1']);
});

test('every object has what its schema requires, every id is one of a kind, and every reference leads to an object in the file', () => {
  const { bundle } = build([det(1), det(2, { mitre: 'T1498.001', src_ip: '2001:db8::7', dst_ip: '2001:db8::9', proto: 'udp' }), det(3, { mitre: '' })], [inc('10.99.0.7')]);
  const o = bundle.objects, ids = new Set(o.map((x) => x.id));
  assert.equal(ids.size, o.length);
  const need: Record<string, string[]> = {
    identity: ['name'], 'observed-data': ['first_observed', 'last_observed', 'number_observed', 'object_refs'], 'attack-pattern': ['name'],
    sighting: ['sighting_of_ref'], incident: ['name'], relationship: ['relationship_type', 'source_ref', 'target_ref'],
    'ipv4-addr': ['value'], 'ipv6-addr': ['value'], 'network-traffic': ['protocols'],
  };
  for (const x of o) {
    assert.ok(need[x.type], `a type the file may hold: ${x.type}`);
    assert.match(x.id, ID);
    assert.ok(x.id.startsWith(`${x.type}--`));
    assert.equal(x.spec_version, '2.1');
    for (const k of need[x.type]) assert.ok(x[k] !== undefined && x[k] !== '' && x[k] !== null, `${x.type}.${k}`);
    const observable = ['ipv4-addr', 'ipv6-addr', 'network-traffic'].includes(x.type);
    // An observable has an id from its values (version 5) and no maker or time. Everything else is made new (version 4).
    assert.equal(x.id.split('--')[1][14], observable ? '5' : '4');
    if (!observable) {
      assert.match(x.created as string, ISO);
      assert.match(x.modified as string, ISO);
      assert.equal(x.created_by_ref, x.type === 'identity' ? undefined : o[0].id);
    }
    for (const [k, v] of Object.entries(x)) {
      if (k !== 'id' && (k.endsWith('_ref') || k.endsWith('_refs'))) for (const r of [v].flat()) assert.ok(ids.has(r as string), `${x.type}.${k} leads to ${r}`);
    }
    assert.ok(!JSON.stringify(x).includes('null') && !Object.values(x).includes(undefined), `${x.type} has no empty value`);
  }
  const [six] = of(o, 'network-traffic').filter((x) => (x.protocols as string[])[0] === 'ipv6');
  assert.deepEqual(six.protocols, ['ipv6', 'udp']);
  assert.equal(of(o, 'ipv6-addr').length, 2);
  assert.equal(of(o, 'attack-pattern').find((x) => x.name === 'T1498.001')!.external_references![0 as never]['url'], 'https://attack.mitre.org/techniques/T1498/001/');
});

test('a rule without a technique: no sighting and no technique, and the rule is still named', () => {
  const o = build([det(1, { mitre: '' }), det(2, { mitre: 'see notes' })]).bundle.objects;
  assert.equal(of(o, 'sighting').length + of(o, 'attack-pattern').length, 0);
  assert.equal(of(o, 'observed-data').length, 2);
  assert.equal((of(o, 'observed-data')[0].external_references as { external_id: string }[])[0].external_id, '1200001');
});

test('two detections of one technique and one kind of traffic share the technique, the traffic and the addresses', () => {
  const o = build([det(1, { src_port: 51000 }), det(2, { src_port: 51000 })]).bundle.objects;
  assert.deepEqual([of(o, 'ipv4-addr').length, of(o, 'network-traffic').length, of(o, 'attack-pattern').length], [2, 1, 1]);
  assert.deepEqual([of(o, 'observed-data').length, of(o, 'sighting').length], [2, 2]);
});

test('only what the device names: no port, protocol or confidence that it did not give', () => {
  const o = build([det(1, { proto: undefined, src_port: undefined, dst_port: 0, confidence: undefined, category: '', severity: 9, rule_msg: '' })]).bundle.objects;
  const [flow] = of(o, 'network-traffic'), [seen] = of(o, 'observed-data'), [sighting] = of(o, 'sighting');
  assert.deepEqual(flow.protocols, ['ipv4']);
  assert.deepEqual(Object.keys(flow).sort(), ['dst_ref', 'id', 'protocols', 'spec_version', 'src_ref', 'type']);
  assert.ok(!('confidence' in seen) && !('labels' in seen) && !('confidence' in sighting) && !('description' in sighting));
  assert.deepEqual(seen.external_references, [{ source_name: 'HookProbe OS rule', external_id: '1200001' }, { source_name: 'HookProbe OS record', external_id: 'det:heqk:1' }]);
  assert.deepEqual(of(build([det(1, { proto: 'ip' })]).bundle.objects, 'network-traffic')[0].protocols, ['ipv4']);
  assert.deepEqual(of(build([det(1, { proto: 'icmp', dst_port: 0, src_port: undefined })]).bundle.objects, 'network-traffic')[0].protocols, ['ipv4', 'icmp']);
  assert.equal(of(build([det(1, { confidence: 7 })]).bundle.objects, 'observed-data')[0].confidence, 100);
});

test('never written: a number that stands for an IPv6 source, a name, a hardware address', () => {
  // 240.0.0.0/5 and 248.0.0.0/5 are the device's own numbers for IPv6 sources (store/sourceName.ts); nobody has such an address.
  const rows = [det(1, { src_ip: '248.0.0.3', src_device: '02:00:00:00:00:51', hostname: 'laptop' }), det(2, { src_ip: '240.0.0.5' }), det(3, { src_ip: '' })];
  const { bundle, counts } = build(rows, [inc('248.0.0.3')]);
  const text = JSON.stringify(bundle), o = bundle.objects;
  assert.equal(counts.detections, 3);
  for (const word of ['248.0.0.3', '240.0.0.5', '02:00:00:00:00:51', 'laptop', 'mac-addr']) assert.ok(!text.includes(word), word);
  assert.deepEqual(of(o, 'ipv4-addr').map((x) => x.value), ['203.0.113.9']);
  // The device writes that number into the incident's title as if it were an address. The file says it in words.
  assert.equal(of(o, 'incident')[0].name, 'Telnet attempt from IPv6-only device no. 3 (2 detections)');
  for (const flow of of(o, 'network-traffic')) assert.ok(!('src_ref' in flow) && flow.dst_ref);
  // The incident still leads to the detection of its source.
  assert.equal(of(o, 'relationship').length, 1);
});

test('left out and counted: a record from before the clock was set, and a detection that names no address', () => {
  const { bundle, counts } = build(
    [det(1), det(2, { ts: 4000 }), det(3, { src_ip: '', dst_ip: '' }), det(4, { src_ip: '', dst_ip: '0.0.0.0' })],
    [inc('10.99.0.7'), inc('10.99.0.8', { ts: 4000 })],
  );
  assert.deepEqual(counts, { incidents: 1, detections: 1, noTime: 2, noAddress: 2 });
  assert.equal(of(bundle.objects, 'observed-data').length, 1);
  assert.ok(!JSON.stringify(bundle).includes('1970-'));
});

test('a text that is no address is not written as one, so no file holds an object the standard refuses', () => {
  // The device writes addresses only. These are here so that a fault elsewhere cannot make a file that is not STIX.
  const none = ['abc', '10.99.0', '10.99.0.256', '1.2.3.4.5', ' 10.99.0.7', '10.99.0.7/24', '010.099.000.007', 'fe80::zz', 'fe80::1%eth0', '::ffff:10.0.0.1', '1::2::3', ':', '::', '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7'];
  for (const text of none) {
    const alone = build([det(1, { src_ip: text, dst_ip: '' })]);
    assert.deepEqual([alone.counts.detections, alone.counts.noAddress, alone.bundle.objects.length], [0, 1, 1], text);
    const flow = of(build([det(1, { src_ip: text })]).bundle.objects, 'network-traffic')[0];
    assert.ok(!('src_ref' in flow) && flow.dst_ref, text);
    const back = of(build([det(1, { dst_ip: text })]).bundle.objects, 'network-traffic')[0];
    assert.ok(back.src_ref && !('dst_ref' in back), text);
  }
  // An IPv6 address in every way of writing it is one, in lower case.
  for (const [text, value] of [['2001:DB8::A', '2001:db8::a'], ['::1', '::1'], ['fe80::', 'fe80::'], ['1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7:8'], ['1::8', '1::8'], ['1:2:3:4:5:6:7::', '1:2:3:4:5:6:7::']]) {
    const o = build([det(1, { src_ip: text, dst_ip: '2001:db8::9' })]).bundle.objects;
    assert.deepEqual(of(o, 'ipv6-addr').map((x) => x.value), [value, '2001:db8::9'], text);
    assert.equal(of(o, 'ipv6-addr')[0].id, `ipv6-addr--${v5(`{"value":"${value}"}`)}`);
    assert.deepEqual(of(o, 'network-traffic')[0].protocols, ['ipv6', 'tcp']);
  }
});

test('a port that is none and a time that no date can hold are not written', () => {
  for (const bad of [70000, 65536, -1, 1.5, NaN, '23', null]) {
    const flow = of(build([det(1, { src_port: bad, dst_port: bad })]).bundle.objects, 'network-traffic')[0];
    assert.ok(!('src_port' in flow) && !('dst_port' in flow), String(bad));
  }
  assert.deepEqual(of(build([det(1, { src_port: 65535, dst_port: 1 })]).bundle.objects, 'network-traffic').map((f) => [f.src_port, f.dst_port]), [[65535, 1]]);
  // NaN and a time in milliseconds would stop the export or write a year of six digits. They are counted as without a time.
  for (const ts of [NaN, Infinity, -Infinity, T * 1000, 253402300800]) {
    const { bundle, counts } = build([det(1, { ts })], [inc('10.99.0.7', { ts })]);
    assert.deepEqual([counts.noTime, counts.detections, counts.incidents, bundle.objects.length], [2, 0, 0, 1], String(ts));
  }
  const last = build([det(1, { ts: 253402300799 })]).bundle.objects;
  assert.equal(of(last, 'observed-data')[0].created, '9999-12-31T23:59:59.000Z');
  // A record without an id of its own has one reference, the rule.
  assert.equal((of(build([det(1, { id: '' })]).bundle.objects, 'observed-data')[0].external_references as unknown[]).length, 1);
});

test('an incident: the device\'s title, what it counts, and one link to each of its detections in the file', () => {
  const { bundle } = build([det(1), det(2), det(3, { src_ip: '10.99.0.8' })], [inc('10.99.0.7', { title: 'Telnet attempt from 10.99.0.7 (9 detections)' }), inc('10.99.0.9', { title: 'Scan' })]);
  const o = bundle.objects, [a, b] = of(o, 'incident'), at = new Date((T - 60) * 1000).toISOString();
  assert.deepEqual([a.name, a.created, a.modified], ['Telnet attempt from 10.99.0.7 (9 detections)', at, at]);
  assert.equal(a.description, 'Medium priority, open. The device counts 9 detections; 2 are in this file.');
  assert.equal(b.description, 'Medium priority, open. 0 of its detections are in this file.');
  // An incident that names neither: the sentence does not say "undefined".
  assert.equal(of(build([det(1)], [inc('10.99.0.7', { priority: undefined, status: '', title: 'Scan' })]).bundle.objects, 'incident')[0].description, '1 of its detections is in this file.');
  const links = of(o, 'relationship'), mine = of(o, 'observed-data').filter((x) => (x.external_references as { external_id: string }[])[1].external_id !== 'det:heqk:3');
  assert.deepEqual(links.map((l) => [l.relationship_type, l.source_ref, l.target_ref]), mine.map((x) => ['related-to', a.id, x.id]));
  assert.equal(of(build([det(1)], [inc('10.99.0.7', { title: 'Telnet attempt from 10.99.0.7 (1 detections)' })]).bundle.objects, 'incident')[0].description,
    'Medium priority, open. The device counts 1 detection; 1 is in this file.');
});

test('made twice: an address and its traffic have the same id, and everything else is new', () => {
  const a = build([det(1)], [inc('10.99.0.7')]).bundle, b = build([det(1)], [inc('10.99.0.7')]).bundle;
  const fixed = (x: StixObject) => ['ipv4-addr', 'network-traffic'].includes(x.type);
  assert.deepEqual(a.objects.filter(fixed).map((x) => x.id), b.objects.filter(fixed).map((x) => x.id));
  assert.notEqual(a.id, b.id);
  const other = new Set(b.objects.filter((x) => !fixed(x)).map((x) => x.id));
  for (const x of a.objects.filter((y) => !fixed(y))) assert.ok(!other.has(x.id), x.type);
});
