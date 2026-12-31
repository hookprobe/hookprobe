// Neuro M8 (doc 57 §4), browser leg — CHANGES the device, so it runs only from tools/neuro_policy/m8_e2e.sh
// (UI_SPEC_DIR=specs/m8), never in the read-only live suite. It runs after the API leg there: the scanner's
// confirmed detection (a 75 s sustained scan) is already on the device, and its proposal is valid for 30 min.
const SCAN = '10.0.2.77';

export default async function (t) {
  const { page, ok, go, seen, vis } = t;
  // M8_SYNTH=1 (doc 57 §4b, supplementary): today's kernel records no confirmed-scan detection for the test traffic,
  // so append ONE synthetic confirmed row to the device's /api/detections answer. Every other call, including the
  // approval POST and /api/actions, goes to the real device.
  if (process.env.M8_SYNTH === '1') {
    await page.route('**/api/detections*', async (r) => {
      const res = await r.fetch();
      const j = await res.json();
      j.detections = [{ id: 'det:synthetic:1', ts: `${Math.floor(Date.now() / 1000)}.000`, rule_id: 1200113, rule_msg: 'Port scan (DROP, quarantine)', category: 'port_scan', severity: 2, mitre: 'T1046', src_ip: SCAN, dst_ip: '10.0.2.15', dst_port: 20101, confidence: '0.9' }, ...(j.detections || [])];
      j.count = j.detections.length;
      await r.fulfill({ response: res, json: j });
    });
  }
  t.at = 'open the scanner incident';
  await go('/investigate/queue', 3000);
  await page.locator('.inv-q-item', { hasText: `${SCAN} · ` }).first().click();
  await page.waitForTimeout(1500);
  ok(await seen(page.locator('.proposal-what', { hasText: `Hold internet traffic of ${SCAN}` }), 15000), 'Mission Control computes the proposal from the device\'s detections');
  await t.shot('proposal');

  t.at = 'approve for 1 min';
  await page.locator('.proposal-approve label', { hasText: '1 min' }).locator('input').check();
  await page.click('.proposal-approve-btn');
  await t.approve({});
  ok(await seen(page.locator('.proposal-active', { hasText: SCAN }), 8000), 'the device reports the hold active');
  ok(await vis(page.locator('[role=status]', { hasText: 'ends by itself in 1 min' })), 'the owner is told it ends by itself');
  await t.shot('active');

  t.at = 'audit';
  const audit = await page.evaluate(async () => (await (await fetch('/api/actions')).json()).audit);
  ok(audit.some((x) => x.ok && x.target === SCAN && /^hqprop1 [0-9a-f]{12} r2 scan\.confirmed\.ip/.test(x.reason)), 'the audit row carries the provenance');

  t.at = 'expiry';
  await page.waitForTimeout(70000);
  const act = await page.evaluate(async () => (await (await fetch('/api/actions')).json()).active);
  ok(!act.some((x) => x.target === SCAN), 'after 70 s the hold has ended by itself');
}
