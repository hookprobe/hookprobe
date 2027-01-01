// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Unit tests for src/store/deviceNames.ts: the name beside an address in a list of detections, and whose an incident is.
// (`named`, `holderAt` and `oneHolder` are tested with the trace page, in journey.test.ts.)
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { INCIDENT_NEW_LEASE, countInTitle, detectionSource, incidentRowSource, incidentSource, targetText, whoAt } from '../../src/store/deviceNames.ts';

const T = 1_800_000_000;
// As heqk writes a lease row: the lease of this laptop started ten minutes before T.
const lease = { id: 'dev-020000000051', ip: '10.99.0.7', mac: '02:00:00:00:00:51', first_seen: T - 600, last_seen: T, hostname: 'laptop', source: 'dhcp' };
// A row that is no lease: its `first_seen` is the first time the gateway saw the address, and nothing follows from it.
const seen = { id: 'dev-020000000052', ip: '10.99.0.8', mac: '02:00:00:00:00:52', first_seen: T - 60, last_seen: T, label: 'printer', source: 'arp' };
const rows = [lease, seen];

test('a record has the device\'s name beside its address only when that device had the address then', () => {
  assert.equal(whoAt(rows, '10.99.0.7', T - 60), 'laptop · 10.99.0.7');
  assert.equal(whoAt(rows, '10.99.0.7', T - 600), 'laptop · 10.99.0.7', 'the second in which the lease starts');
  assert.equal(whoAt(rows, '10.99.0.7', T - 7200), '10.99.0.7', 'older than the lease: the address alone');
  assert.equal(whoAt(rows, '10.99.0.7'), 'laptop · 10.99.0.7', 'without a time: who has it now');
  assert.equal(whoAt(rows, '203.0.113.9', T), '203.0.113.9', 'no row: the address alone');
  assert.equal(whoAt([{ ...lease, hostname: null }], '10.99.0.7', T), '10.99.0.7', 'a row without a name');
  assert.equal(whoAt(rows, '10.99.0.8', T - 7200), 'printer · 10.99.0.8', 'a row that is no lease is read as before');
  // The address never goes: any device can send any name.
  assert.equal(whoAt([{ ...lease, hostname: 'router' }], '10.99.0.7', T), 'router · 10.99.0.7');
});

test('what an action is about: the name beside a hardware address or an address, and everything else as the device sent it', () => {
  assert.equal(targetText(rows, '02:00:00:00:00:51'), 'laptop · 02:00:00:00:00:51');
  assert.equal(targetText([{ ...lease, mac: '02:00:00:00:00:AB' }], '02:00:00:00:00:ab', true), 'laptop · 02:00:00:00:00:ab', 'capital letters make no difference');
  assert.equal(targetText(rows, '10.99.0.7'), 'laptop · 10.99.0.7', 'an address that is held now: who has it now');
  assert.equal(targetText(rows, '10.99.0.7', true), '10.99.0.7', 'in the record of actions nobody knows who had it then');
  assert.equal(targetText(rows, '02:00:00:00:00:51', true), 'laptop · 02:00:00:00:00:51', 'a hardware address is the same device then and now');
  for (const other of ['ads.example', 'inc:heqk:10.99.0.7', '203.0.113.9', '']) assert.equal(targetText(rows, other), other);
});

test('a detection in a list: a source that is no address of this network is said as before', () => {
  const det = (o: object) => ({ src_ip: '10.99.0.7', ts: T - 60, ...o });
  assert.equal(detectionSource(rows, det({})), 'laptop · 10.99.0.7');
  assert.equal(detectionSource(rows, det({ ts: T - 7200 })), '10.99.0.7');
  assert.equal(detectionSource(rows, det({ src_ip: '248.0.0.3', src_device: '02:00:00:00:00:77' })), 'Device 02:00:00:00:00:77', 'a device that uses IPv6 only');
  assert.equal(detectionSource(rows, det({ src_ip: '240.0.0.5' })), 'IPv6 source no. 5');
  assert.equal(detectionSource(rows, det({ src_ip: '' })), '', 'no source: the page writes its dash');
  assert.equal(detectionSource([], det({})), '10.99.0.7', 'the device list not read yet');
});

test('an incident is one device\'s only as far as the lease covers its oldest detection', () => {
  const inc = (times: number[], count = times.length, devices = rows, ip = '10.99.0.7') => incidentSource(devices, ip, times, count);
  assert.deepEqual(inc([T - 60, T - 300]), { text: 'laptop · 10.99.0.7', newLease: false }, 'every detection since the lease began');
  assert.deepEqual(inc([T - 60, T - 7200]), { text: '10.99.0.7', newLease: true }, 'one from before the lease: not named, and the page says why');
  assert.match(INCIDENT_NEW_LEASE, /not known/);
  // The page holds fewer detections than the device counts for the incident: the oldest is not known here.
  assert.deepEqual(inc([T - 60], 3), { text: '10.99.0.7', newLease: false }, 'fewer held than counted: a lease names nobody, and no new lease is claimed');
  assert.deepEqual(inc([], 2), { text: '10.99.0.7', newLease: false }, 'the list of detections not read yet');
  assert.deepEqual(inc([T - 60, T - 61, T - 62], 2), { text: 'laptop · 10.99.0.7', newLease: false }, 'a list newer than the incident\'s count');
  assert.deepEqual(inc([T - 7200], 1, rows, '10.99.0.8'), { text: 'printer · 10.99.0.8', newLease: false }, 'a row that is no lease tells nothing about time');
  assert.deepEqual(inc([], 2, rows, '10.99.0.8'), { text: 'printer · 10.99.0.8', newLease: false });
  assert.deepEqual(inc([T - 60], 1, rows, '203.0.113.9'), { text: '203.0.113.9', newLease: false }, 'a source on the internet');
  assert.deepEqual(inc([T - 60], 1, rows, '240.0.0.5'), { text: 'IPv6 source no. 5', newLease: false });
  assert.deepEqual(inc([T - 60], 1, rows, ''), { text: '', newLease: false });
});

test('an incident of the list: the number of its detections is read from the end of its title', () => {
  assert.equal(countInTitle('C2 port 4444 from 10.99.0.7 (3 detections)'), 3);
  assert.equal(countInTitle('C2 port 4444 from 10.99.0.7 (1 detections)'), 1, 'heqk writes the same word for one');
  assert.equal(countInTitle('C2 port 4444 from 10.99.0.7 (12 detections) and more'), Infinity, 'only at the end');
  assert.equal(countInTitle('A rule with a long text from 10.99.0.7 (12 detec'), Infinity, 'a title that came cut says no number');
  assert.equal(countInTitle('Kitchen camera contacted a malware host'), Infinity);

  const rows = [lease, seen];
  const det = (src_ip: string, ts: number) => ({ src_ip, ts });
  const row = (device_ip: string, n: number | null) => ({ device_ip, title: `Port scan from ${device_ip}${n === null ? '' : ` (${n} detections)`}` });
  // All its detections are held, and the lease covers the oldest: the device is named.
  assert.deepEqual(incidentRowSource(rows, [det('10.99.0.7', T - 60), det('10.99.0.7', T - 300), det('10.99.0.8', T - 9000)], row('10.99.0.7', 2)),
    { text: 'laptop · 10.99.0.7', newLease: false });
  // The oldest is older than the lease: nobody is named.
  assert.deepEqual(incidentRowSource(rows, [det('10.99.0.7', T - 60), det('10.99.0.7', T - 900)], row('10.99.0.7', 2)), { text: '10.99.0.7', newLease: true });
  // Fewer held than counted, no number in the title, or no list of detections yet: a lease names nobody.
  assert.equal(incidentRowSource(rows, [det('10.99.0.7', T - 60)], row('10.99.0.7', 2)).text, '10.99.0.7');
  assert.equal(incidentRowSource(rows, [det('10.99.0.7', T - 60)], row('10.99.0.7', null)).text, '10.99.0.7');
  assert.equal(incidentRowSource(rows, [], row('10.99.0.7', 1)).text, '10.99.0.7');
  // A row that is no lease names its device in each of these cases, as on the incident page.
  assert.equal(incidentRowSource(rows, [], row('10.99.0.8', null)).text, 'printer · 10.99.0.8');
  assert.equal(incidentRowSource(rows, [det('10.99.0.8', T - 9000)], row('10.99.0.8', 1)).text, 'printer · 10.99.0.8');
  assert.equal(incidentRowSource([], [det('10.99.0.7', T - 60)], row('10.99.0.7', 1)).text, '10.99.0.7', 'no device list');
});

test('the same in the kernel source', () => {
  const src = readFileSync(new URL('../../../kernel/kernel/src/mcstate.rs', import.meta.url), 'utf8');
  const has = (line: string, why: string) => assert.ok(src.includes(line), why);
  // One incident of all the detections kept from one address, whatever their age.
  has('            if d.src != src || rulecat::src_is_mac_hash(d.rule_id) {', 'an incident is every kept detection of one source address');
  // Its time is the newest detection's, so the page does not call it "opened".
  has('                None => (sev, d.ts_ms, 1, d.rule_id),', 'the first row met is the newest, and its time is kept');
  has('        let Some((worst, last, count, rule)) = self.incident_of(src) else { return false };', 'the incident is written from that');
  has('        ts(out, last);', 'the incident\'s time is the newest detection\'s');
  // `evidence` is the number of its detections; `related_events` names only the newest ten.
  has('        let _ = write!(out, ",\\"confidence\\":{},\\"evidence\\":{},\\"model\\":null,\\"related_events\\":[", conf, count);', 'evidence counts the detections');
  has('            if d.src == src && !rulecat::src_is_mac_hash(d.rule_id) && k < 10 {', 'related_events: the newest ten');
  // The list of detections says how many rows it wrote and no total, and it stops where its buffer ends.
  has('        let _ = write!(out, "],\\"count\\":{}}}", n);', 'the list counts its own rows');
  has('            if out.overflow || out.len + 32 > out.buf.len() {', 'the list can come cut');
  // A row of the incident list has no number of its own: it stands at the end of the title, and counts the same detections.
  has('            let _ = write!(tw, "{} from {} ({} detections)", rulecat::lookup_or_generic(e.4).msg, ip, e.3);', 'the title ends with the number of detections');
  has('            if d.src == 0 || rulecat::src_is_mac_hash(d.rule_id) {', 'the list counts every kept detection of an address');
  has('            let mut tb = [0u8; 96];', 'a title has 96 bytes, so a long rule text can cut the number off');
});
