// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * journeyDemo — simulated journeys for "Follow the packet". DEMO DATA: nothing here happened on any network.
 *
 * Fixed for a given clock, built through the same `buildJourney` as live rows, and never put in one list with
 * them (TraceApp shows one or the other). Outside addresses come from the ranges reserved for documentation
 * (RFC 5737). Some records here (interface, outside port, the decision on allowed traffic, a failed send) are
 * not served by the device yet: docs/design/follow-the-packet-kernel-request.md.
 */
import type { PathDoc, PathEvent, PathNode } from './journey.ts';

export interface Demo { key: string; name: string; line: string; doc: PathDoc }

const ev = (id: string, ts: number | null, from: string, to: string, verb: string, evidence: PathEvent['evidence'], source: string, why: string, x: Partial<PathEvent> = {}): PathEvent =>
  ({ id: `demo:${id}`, ts, from, to, verb, evidence, confidence: evidence === 'unknown' ? null : evidence === 'inferred' ? 0.6 : 0.95, source, why, ...x });
const gw: PathNode = { id: 'gw', kind: 'gateway', title: 'This gateway', sub: '10.66.0.1', group: 'gateway', facts: [['Came in on', 'Wi-Fi (demo)']] };
const checks: PathNode = { id: 'checks', kind: 'check', title: 'Security checks', sub: 'Let through', group: 'gateway', facts: [['Decision', 'Let through, no rule matched']] };
const nat = (port: number): PathNode => ({ id: 'nat', kind: 'translate', title: 'Address translated', sub: `192.0.2.44:${port}`, group: 'gateway', facts: [['Outside address', '192.0.2.44'], ['Outside port', String(port)]] });
const device = (ip: string, title: string): PathNode => ({ id: `ip:${ip}`, kind: 'device', title, sub: ip, facts: [['Address', ip]] });
const dest = (ip: string, port: number): PathNode => ({ id: 'dst', kind: 'destination', title: ip, sub: `port ${port}`, facts: [['Address', ip], ['Port', String(port)]] });
const FUTURE = 'Some records in this demo are ones the device does not serve yet.';

/** `now` = the clock the demos hang on (the sample clock in the page, a constant in tests). */
export function demos(now: number): Demo[] {
  const a = now - 300, b = now - 52, c = now - 240, d = now - 180, e = now - 120, f = now - 90;
  return [
    {
      key: 'answered', name: 'Sent and answered', line: 'A laptop opens a web page and gets an answer.',
      doc: {
        format: 'hookprobe.path/1', id: 'demo:trace:1', mode: 'demo', title: 'Laptop opens a web page', proto: 'tcp', source: '10.66.0.21:51544', destination: '203.0.113.10:443',
        nodes: [device('10.66.0.21', 'Alina MacBook'), gw, checks, nat(40112), { id: 'link', kind: 'link', title: 'Main uplink', facts: [['Interface', 'wan0 (demo)']] }, dest('203.0.113.10', 443)],
        events: [
          ev('101', a, 'ip:10.66.0.21', 'gw', 'sent to', 'observed', 'Connection table', 'The gateway received the first packet from the laptop.'),
          ev('102', a + 0.001, 'gw', 'checks', 'checked by', 'verified', 'Decision log', 'The decision is in the sealed log and its seal was checked.'),
          ev('103', a + 0.001, 'checks', 'nat', 'translated', 'observed', 'Connection table', 'The inside address was replaced by the outside one.'),
          ev('104', a + 0.002, 'nat', 'link', 'sent out', 'observed', 'Interface counter', 'The packet left on the main uplink.'),
          ev('105', a + 0.031, 'link', 'dst', 'reached', 'inferred', 'This page', 'An answer came back, so the packet very probably arrived. The way there was not seen.'),
          ev('106', a + 0.031, 'dst', 'gw', 'answered', 'observed', 'Connection table', 'The answer came in on the same connection.'),
        ],
        note: FUTURE,
      },
    },
    {
      key: 'blocked', name: 'Blocked', line: 'An isolated camera tries again and is stopped.',
      doc: {
        format: 'hookprobe.path/1', id: 'demo:trace:2', mode: 'demo', title: 'Isolated camera tries again', proto: 'tcp', source: '10.66.0.42:49210', destination: '198.51.100.23:443',
        nodes: [device('10.66.0.42', 'Kitchen camera'), gw,
          { id: 'rule', kind: 'check', title: 'Isolated for 1 hour', sub: 'By you', group: 'gateway', stop: 'blocked', severity: 'high', facts: [['Decision', 'Isolated by you: the device was cut off'], ['Severity', 'High'], ['Reason', 'It tried to connect to 6 other devices'], ['Heading for', '198.51.100.23:443']] }],
        events: [
          ev('201', b, 'ip:10.66.0.42', 'gw', 'sent to', 'observed', 'Detection record', 'The gateway received the packet from the camera.'),
          ev('202', b + 0.001, 'gw', 'rule', 'stopped by', 'observed', 'Detection record', 'You isolated the camera after it tried other devices, so the packet was not passed on.'),
        ],
        related: [{ id: 'demo:det:7', label: 'Local scanning detected', ts: now - 62, evidence: 'observed', why: 'The detection that made you isolate it.' }],
        incidentId: 'INC-0142',
        note: 'The packet was heading for 198.51.100.23:443. It was not passed on, so nothing is drawn after the decision.',
      },
    },
    {
      key: 'flagged', name: 'Looked up, then flagged', line: 'A TV looks up a name, connects, and a rule takes note.',
      doc: {
        format: 'hookprobe.path/1', id: 'demo:trace:6', mode: 'demo', title: 'TV keeps calling the same server', proto: 'tcp', source: '10.66.0.55:40220', destination: '203.0.113.120:443',
        nodes: [device('10.66.0.55', 'Smart TV'), { id: 'dns', kind: 'lookup', title: 'stats.example', sub: '203.0.113.120', facts: [['Name asked for', 'stats.example'], ['Answer given', '203.0.113.120']] }, gw,
          { id: 'rule', kind: 'check', title: 'Beaconing', sub: 'Rule 1200116', group: 'gateway', severity: 'medium', facts: [['Decision', 'Observed only: the traffic was let through'], ['Severity', 'Medium'], ['Rule', '1200116 · beaconing']] },
          nat(40418), { id: 'link', kind: 'link', title: 'Main uplink', facts: [['Interface', 'wan0 (demo)']] }, dest('203.0.113.120', 443)],
        events: [
          ev('601', f, 'ip:10.66.0.55', 'dns', 'looked up', 'observed', 'Name lookups', 'The TV asked this gateway for the name, and got this address.'),
          ev('602', f + 0.018, 'dns', 'gw', 'then connected', 'inferred', 'This page', 'The TV connected to the address it had just been given. Nothing records that the lookup was for this connection.'),
          ev('603', f + 0.019, 'gw', 'rule', 'matched', 'observed', 'Detection record', 'The TV calls this address every 60 s. The rule takes note and does not stop it.'),
          ev('604', f + 0.019, 'rule', 'nat', 'let through', 'observed', 'Detection record', 'The detection records that the rule only took note, so this traffic was let through.'),
          ev('605', f + 0.02, 'nat', 'link', 'sent out', 'observed', 'Interface counter', 'The packet left on the main uplink.'),
          ev('606', f + 0.051, 'link', 'dst', 'reached', 'inferred', 'This page', 'An answer came back, so the packet very probably arrived.'),
          ev('607', f + 0.051, 'dst', 'gw', 'answered', 'observed', 'Connection table', 'The answer came in on the same connection.'),
        ],
        related: [{ id: 'demo:det:9', label: 'Beaconing', ts: f + 0.019, evidence: 'observed', why: 'The rule that took note of this traffic.' }],
        note: FUTURE,
      },
    },
    {
      key: 'multihop', name: 'Many hops, two uplinks', line: 'Two HookProbe nodes record it, the router after them is inferred, and one path is not taken.',
      doc: {
        format: 'hookprobe.path/1', id: 'demo:trace:3', mode: 'demo', title: 'Tablet syncs photos, two uplinks ready', proto: 'udp', source: '10.66.0.33:60120', destination: '203.0.113.80:443',
        nodes: [device('10.66.0.33', 'Ana iPad'), gw, checks, nat(40231),
          { id: 'link', kind: 'link', title: 'Main uplink', facts: [['Interface', 'wan0 (demo)']] },
          { id: 'link2', kind: 'link', title: 'Backup uplink', sub: 'Ready, not used', lane: 1, facts: [['Interface', 'wan1 (demo)'], ['Used by this traffic', 'No']] },
          { id: 'up', kind: 'node', title: 'Building gateway', sub: '192.0.2.1', facts: [['Address', '192.0.2.1'], ['Role', 'A second HookProbe node, one hop further out']] },
          { id: 'isp', kind: 'router', title: 'Provider router', sub: '192.0.2.129', facts: [['Address', '192.0.2.129'], ['How it is known', 'It answered a path test. It keeps no record for this device.']] }, dest('203.0.113.80', 443)],
        events: [
          ev('301', c, 'ip:10.66.0.33', 'gw', 'sent to', 'observed', 'Connection table', 'The gateway received the first packet from the tablet.'),
          ev('303', c + 0.001, 'gw', 'checks', 'checked by', 'verified', 'Decision log', 'The decision is in the sealed log and its seal was checked.'),
          ev('304', c + 0.001, 'checks', 'nat', 'translated', 'observed', 'Connection table', 'The inside address was replaced by the outside one.'),
          ev('305', c + 0.002, 'nat', 'link', 'sent out', 'observed', 'Interface counter', 'The packet left on the main uplink.'),
          ev('306', null, 'nat', 'link2', 'could use', 'declared', 'Configuration', 'The backup uplink is configured. This traffic did not use it.', { alt: true }),
          ev('302', c + 0.005, 'link', 'up', 'received by', 'observed', 'Building gateway', 'The second node recorded the same protocol, outside address and port 3 ms later. It matched nothing else, so this is very probably the same traffic.', { confidence: 0.9 }),
          ev('308', null, 'link2', 'up', 'could use', 'declared', 'Configuration', 'Both uplinks lead to the building gateway.', { alt: true }),
          ev('307', c + 0.011, 'up', 'isp', 'next hop', 'inferred', 'Path test', 'A path test at the same time was answered by this router. The traffic itself may have gone another way.'),
          ev('309', c + 0.042, 'isp', 'dst', 'reached', 'inferred', 'This page', 'An answer came back, so the packet very probably arrived.'),
          ev('310', c + 0.042, 'dst', 'gw', 'answered', 'observed', 'Connection table', 'The answer came in on the same connection.'),
        ],
        note: FUTURE,
      },
    },
    {
      key: 'unknown', name: 'A hop nobody saw', line: 'The part past this gateway stays marked as not seen.',
      doc: {
        format: 'hookprobe.path/1', id: 'demo:trace:4', mode: 'demo', title: 'TV sends data, no answer', proto: 'udp', source: '10.66.0.55:40001', destination: '198.51.100.90:8443',
        nodes: [device('10.66.0.55', 'Smart TV'), gw, { id: 'checks', kind: 'check', title: 'Checks at the start', group: 'gateway', facts: [['Decision record', 'Not reported'], ['Refused later', 'A connection row does not show it']] }, nat(40087), { id: 'beyond', kind: 'gap', title: 'Beyond this gateway', facts: [['Why it is empty', 'This device cannot see past its own outside link.']] }, dest('198.51.100.90', 8443)],
        events: [
          ev('401', d, 'ip:10.66.0.55', 'gw', 'sent to', 'observed', 'Connection table', 'The gateway received the packet from the TV.'),
          ev('402', null, 'gw', 'checks', 'let through at first', 'inferred', 'This page', 'A connection row is made only after the checks let the first packet through. A refusal that came later would not show on it. The decision itself was not recorded.'),
          ev('403', d + 0.002, 'checks', 'nat', 'translated', 'observed', 'Connection table', 'The inside address was replaced by the outside one.'),
          ev('404', d + 0.003, 'nat', 'beyond', 'sent out', 'observed', 'Interface counter', 'The packet left this gateway.'),
          ev('405', null, 'beyond', 'dst', 'not seen', 'unknown', 'No record', 'Nothing came back and nothing past this gateway is visible.'),
        ],
        note: FUTURE,
      },
    },
    {
      key: 'late', name: 'Late and repeated records', line: 'One record arrives late, one arrives twice, and the packet is dropped.',
      doc: {
        format: 'hookprobe.path/1', id: 'demo:trace:5', mode: 'demo', title: 'Phone packet dropped by a full queue', proto: 'tcp', source: '10.66.0.61:52811', destination: '203.0.113.55:443',
        nodes: [device('10.66.0.61', 'Radu phone'), gw, checks, nat(40310), { id: 'queue', kind: 'link', title: 'Main uplink', sub: 'Queue full', stop: 'dropped', facts: [['Reason', 'The uplink queue was full'], ['Security decision', 'None: the packet was allowed'], ['Heading for', '203.0.113.55:443']] }],
        events: [
          ev('501', e, 'ip:10.66.0.61', 'gw', 'sent to', 'observed', 'Connection table', 'The gateway received the packet from the phone.'),
          ev('503', e + 0.004, 'checks', 'nat', 'translated', 'observed', 'Connection table', 'The inside address was replaced by the outside one.'),
          ev('502', e + 0.002, 'gw', 'checks', 'checked by', 'observed', 'Decision log', 'The checks let the packet through. This record arrived after a later one and was put in its place in time.'),
          ev('503', e + 0.004, 'checks', 'nat', 'translated', 'observed', 'Connection table', 'The inside address was replaced by the outside one.'),
          ev('504', e + 0.005, 'nat', 'queue', 'dropped at', 'observed', 'Interface counter', 'The uplink queue was full, so the packet was discarded.'),
        ],
        note: FUTURE,
      },
    },
  ];
}
