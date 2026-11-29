// Neuro M8 (doc 57 §4), browser leg — CHANGES the device, so it runs only from tools/neuro_policy/m8_e2e.sh
// (UI_SPEC_DIR=specs/m8), never in the read-only live suite. It runs after the API leg there: the scanner's
// confirmed detection is already on the device; this leg re-injects the scan (M8_INJECT) so the proposal is fresh.
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCAN = '10.0.2.77';
const here = dirname(fileURLToPath(import.meta.url));

export default async function (t) {
  const { page, ok, go, seen, vis } = t;
  const [bind, qport] = (process.env.M8_INJECT || ':').split(':');
  if (bind && qport) {
    execFileSync('python3', ['-I', join(here, '../../../../../../tools/neuro_policy/m8_frames.py'), 'scan', bind, qport, '150', SCAN], { stdio: 'ignore' });
    await page.waitForTimeout(3000);
  }
  t.at = 'open the scanner incident';
  await go('/investigate/queue', 3000);
  await page.locator('.inv-queue *', { hasText: SCAN }).first().click().catch(() => {});
  ok(await seen(page.locator('.proposal-what', { hasText: `Hold all traffic from ${SCAN}` }), 15000), 'Mission Control computes the proposal from the device\'s detections');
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
