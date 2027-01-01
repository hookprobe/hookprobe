// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The live specs must tell "this is not the device's own data" from a notice that only has the same look.
// Three notices of Mission Control have the look of the sample-data notice and say something true about the device:
//  - "This address is not on the device certificate" (GET /api/health, tls.request_host_covered = false),
//  - "The signed device list was refused" (GET /api/new-devices),
//  - "Settings switched back" (GET /api/config, state "reverted").
// A CM5 that is reached by its management address shows the first. The live spec of the trace page took every notice of
// that look for demo data, and its first check failed there on a correct page (the kernel side's run, 2027-01-01).
// This spec holds the rule that the two live specs share now (`notOwnData`, specs/live/follow-the-packet.mjs), against
// made-up answers: a device that shows all three notices, the same device with a demo journey asked for, and no device.
import { notOwnData } from './live/follow-the-packet.mjs';

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000);
  const flows = [{ id: 'flow:heqk:1:1', ts: now - 300, src_ip: '10.99.0.7', src_port: 51000, dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp', conn_state: 'active', orig_bytes: 900, resp_bytes: 400 }];
  const devices = [{ id: 'dev-020000000051', ip: '10.99.0.7', mac: '02:00:00:00:00:51', first_seen: now - 900, last_seen: now, hostname: 'laptop', source: 'dhcp', active: true }];
  await page.addInitScript(() => { window.EventSource = class extends EventTarget { static CLOSED = 2; readyState = 1; close() {} }; });
  const device = (r) => {
    const p = new URL(r.request().url()).pathname;
    // The address in the browser is not on the certificate: what a device says that is reached by its management address.
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'], tls: { names: ['hookprobe.home'], ips: ['10.99.0.1'], request_host_covered: false, not_after: '20371231235959Z' } }));
    if (p === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], denied: {} }));
    if (p === '/api/new-devices') return r.fulfill(json({ setting: 'internet_only', warning: 'DEVICES.TXT was refused: its signature does not match.', devices_file_refused: true, waiting: [], more: false }));
    if (p === '/api/config') return r.fulfill(json({ state: 'reverted', generation: 7, floor: 1, on_trial: false, window_s: 0, elapsed_s: 0 }));
    if (p === '/api/flows') return r.fulfill(json({ flows, count: flows.length }));
    if (p === '/api/detections') return r.fulfill(json({ detections: [], count: 0 }));
    if (p === '/api/devices') return r.fulfill(json({ count: devices.length, devices }));
    if (p === '/api/engines') return r.fulfill(json({ engines: [] }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 0, incidents: [] }));
    if (p === '/api/lan-access') return r.fulfill(json({ default: 'block', counts: { refused: 0, allowed_by_owner: 0, allowed_by_policy: 0, exception_refused_by_guardrail: 0 }, blocked: [], exceptions: [] }));
    return r.fulfill(json({}, 404));
  };
  const looks = page.locator('.hp-banner--sample');
  const cert = page.locator('.hp-banner--sample[aria-label="Device certificate address"]');
  const list = page.locator('.hp-banner--sample[aria-label="Signed device list"]');
  const back = page.locator('.hp-banner--sample', { hasText: 'Settings switched back' });

  // 1. A device that says three true things in the look of the sample notice.
  t.at = 'a device with three notices: the trace page';
  await page.route('**/api/**', device);
  await go('/investigate/trace', 1500);
  await seen(cert, 8000);
  const shown = async () => [(await vis(cert)) && 'certificate', (await vis(list)) && 'device list', (await vis(back)) && 'switched back'].filter(Boolean).join(', ');
  ok((await shown()) === 'certificate, device list, switched back' && (await looks.count()) === 3,
    `a device reached by an address that is not on its certificate shows three notices in the look of the sample notice (${await shown()}; ${await looks.count()})`);
  ok(/Use one of these instead: hookprobe\.home, 10\.99\.0\.1/.test(await cert.innerText()), 'the certificate notice names the addresses that are on it');
  ok((await seen(page.locator('.tr-rows tbody tr'), 8000)) && !/DEMO DATA/.test(await page.locator('main').innerText()), 'the trace page lists the device\'s own connection, and no demo data');
  ok(!(await vis(notOwnData(page))), 'the live specs\' rule does not take one of the three for sample data');

  t.at = 'a device with three notices: the timeline';
  await go('/observe/events', 1500);
  await seen(cert, 8000);
  ok((await looks.count()) === 3 && !(await vis(notOwnData(page))), `on another page the three are there too, and none is taken for sample data (${await looks.count()})`);

  // 2. The same device, with a demo journey asked for: the trace page's own notice is found among the three.
  t.at = 'a device with three notices: a demo journey';
  await go('/investigate/trace/?demo', 1500);
  const demo = page.locator('.tr-demo');
  ok((await seen(demo, 8000)) && /DEMO DATA/.test(await demo.innerText()) && (await looks.count()) === 4 && (await vis(notOwnData(page))),
    `with a demo journey asked for, the trace page says DEMO DATA beside the three, and the rule finds it (${await looks.count()})`);

  // 3. No device answers: the shell says "Sample data" on every page, and the rule finds that.
  t.at = 'no device: the trace page';
  await page.unroute('**/api/**', device);
  await page.route('**/api/**', (r) => r.fulfill(json({}, 404)));
  const sample = page.locator('.hp-banner--sample', { hasText: 'No device is answering' });
  await go('/investigate/trace', 1500);
  ok((await seen(sample, 8000)) && /DEMO DATA/.test(await page.locator('main').innerText()) && (await vis(notOwnData(page))), 'without a device the trace page says "Sample data" and DEMO DATA, and the rule finds it');
  t.at = 'no device: the timeline';
  await go('/observe/events', 1500);
  ok((await seen(sample, 8000)) && !(await vis(demo)) && (await vis(notOwnData(page))), 'without a device another page says "Sample data", and the rule finds that too');
  ok((await shown()) === '', `and none of the three device notices is shown without a device (${await shown()})`);
}
