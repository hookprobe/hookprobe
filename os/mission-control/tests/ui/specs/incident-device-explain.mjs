// "Explained on this device" (DeviceExplanation.tsx, ADR 0071 C4): the incident view's card for the answer of
// the device's own model. The replies are the objects the device's harness writes
// (tests/unit/fixtures/device-answer; kept equal to the harness by os/conductor's ui_fixtures test).
//  - preview: a labelled sample, no request;
//  - a device with no model: the device's own message, no button, nothing invented;
//  - a device that explains: the model's words set apart, the rule's verdict named as the rule's;
//  - an answer that did not pass the device's checks: the device's sentence, none of the model's text;
//  - an investigation: what the model asked the device to check;
//  - text from the device can never become markup.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const FIX = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'unit', 'fixtures', 'device-answer');
const fixture = (name) => JSON.parse(readFileSync(join(FIX, `${name}.json`), 'utf8'));
const ID = 'inc:heqk:198.51.100.1';

export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const card = page.locator('.dx-card');
  let asked = 0;
  let sent = null; // the headers of the last explain POST
  const device = async (status, reply, replyStatus = 200) => {
    asked = 0;
    sent = null;
    await page.unroute('**/api/**').catch(() => {});
    await page.route('**/api/**', (r) => {
      const p = new URL(r.request().url()).pathname;
      if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids', 'wan'] }));
      if (p === '/api/planner/status') return r.fulfill(json(status));
      if (p === '/api/session') return r.fulfill(json({ csrf: 'tok-7', next_seq: 1 }));
      if (p === `/api/planner/incidents/${encodeURIComponent(ID)}/explain` && r.request().method() === 'POST') { asked++; sent = r.request().headers(); return r.fulfill(json(reply, replyStatus)); }
      if (p === `/api/incidents/${encodeURIComponent(ID)}`) {
        return r.fulfill(json({ id: ID, ts: 1795000000, title: 'Port scan from 198.51.100.1', device_ip: '198.51.100.1', priority: 'medium', status: 'open', threat_score: 0.4,
          explanation: { why: 'Port scan seen from this address.', confidence: 0.8, evidence: 1, model: null, related_events: [] },
          attack_path: { incident: ID, node_count: 0, edge_count: 0, nodes: [], edges: [] } }));
      }
      return r.fulfill(json({}, 404));
    });
    await go(`/investigate/incident/?id=${encodeURIComponent(ID)}`, 1800);
  };

  // Preview: no device answers, the labelled sample is shown and nothing is asked.
  await go('/investigate/incident/', 1800);
  ok(await vis(card), 'preview: the card is on the incident view');
  ok(await vis(card.locator('.dx-who--model')) && await vis(card.locator('text=Sample data: connect a device')), 'preview: a sample answer, labelled as sample');
  ok(!(await vis(card.locator('button'))), 'preview: no button that could ask a device that is not there');

  // A device with no model for this: its own message, no button.
  await device({ configured: false, endpoint: null, model: null, message: 'No AI planner is configured on this device.' }, {});
  ok(await vis(card.locator('text=No AI planner is configured on this device.')), 'no model: the device’s own message');
  ok(!(await vis(card.locator('button'))) && asked === 0, 'no model: nothing to press, nothing asked');

  // A device that explains.
  const ready = { configured: true, endpoint: 'on this device', model: 'heqk-engine' };
  await device(ready, fixture('verified-rule-differs'));
  ok(await vis(card.locator('button', { hasText: 'Explain this incident' })) && asked === 0, 'ready: one button, nothing asked before it is pressed');
  await card.locator('button', { hasText: 'Explain this incident' }).click();
  ok(await seen(card.locator('blockquote.dx-quote', { hasText: 'The connections look like a routine software update.' }), 5000), 'answered: the model’s words, set apart as a quotation');
  ok(asked === 1, 'answered: one request to the device');
  ok(sent && sent['x-hq-csrf'] === 'tok-7', 'answered: the request carried the session\'s CSRF token (ADR 0053)');
  ok(await vis(card.locator('.prow', { hasText: 'Verdict' }).filter({ hasText: 'Suspicious · the device\'s rule' })), 'answered: the verdict shown is the rule’s');
  ok(await vis(card.locator('.prow', { hasText: 'The model\'s reading' }).filter({ hasText: 'Looks harmless · not a decision' })), 'answered: the model’s different reading is named as the model’s');
  ok(await card.locator('.dx-warn li').count() === 2, 'answered: both warnings of the device are listed');
  ok(await vis(card.locator('text=Decided by a rule of this device. A model explains; it never decides.')), 'answered: who decided is said');

  // An answer that did not pass: no model text at all.
  await device(ready, fixture('verified-not-shown'));
  await card.locator('button', { hasText: 'Explain this incident' }).click();
  ok(await seen(card.locator('p.dx-text', { hasText: 'did not pass the device\'s checks and is not shown' }), 5000), 'not shown: the device’s sentence');
  ok(!(await vis(card.locator('blockquote'))) && await vis(card.locator('.dx-who--device')), 'not shown: nothing is presented as a model’s words');

  // An investigation: its steps.
  await device(ready, fixture('investigated-mixed'));
  await card.locator('button', { hasText: 'Explain this incident' }).click();
  ok(await seen(card.locator('.dx-steps li').nth(1), 5000) && await card.locator('.dx-steps li').count() === 2, 'investigation: one line per model call');
  ok(await vis(card.locator('.dx-steps', { hasText: 'lookup_reputation R1 → ran → finding clears → next call' })), 'investigation: what was checked, in the device’s words');

  // Text from the device is text.
  const hostile = { ...fixture('verified-rule-agrees'), answer: '<img src=x onerror="window.__dx=1"><b>bold</b>', warnings: ['<script>window.__dx=2</script>'] };
  await device(ready, hostile);
  await card.locator('button', { hasText: 'Explain this incident' }).click();
  ok(await seen(card.locator('blockquote', { hasText: '<b>bold</b>' }), 5000), 'markup in an answer is shown as the characters it is');
  ok(await card.locator('blockquote img, blockquote b, .dx-warn script').count() === 0 && (await page.evaluate(() => window.__dx)) === undefined, 'no element was made from it and nothing ran');

  // A device that takes its time: "pending" at once, then the object when asked again.
  let polls = 0;
  await device(ready, { pending: true });
  await page.route(`**/api/planner/incidents/${encodeURIComponent(ID)}/explain`, (r) => {
    if (r.request().method() !== 'GET') return r.fallback();
    polls++;
    return r.fulfill(json(polls < 2 ? { pending: true } : fixture('verified-rule-agrees')));
  });
  await card.locator('button', { hasText: 'Explain this incident' }).click();
  ok(await seen(card.locator('button', { hasText: 'Explaining' }), 3000) && !(await vis(card.locator('blockquote'))), 'pending: the card says it is working and shows no answer yet');
  ok(await seen(card.locator('blockquote.dx-quote', { hasText: 'One device contacted 40 hosts' }), 15000) && polls === 2, 'pending: it asks again until the answer is there, then shows it');

  // The device refuses at the time of asking.
  await device(ready, { error: 'not_configured', message: 'The explainer model is not loaded.' }, 503);
  await card.locator('button', { hasText: 'Explain this incident' }).click();
  ok(await seen(card.locator('text=The explainer model is not loaded.'), 5000) && !(await vis(card.locator('blockquote'))), 'refused when asked: the device’s message, no answer made up');
  ok(!(await vis(card.locator('button'))), 'no model: the button goes');

  // The device is busy with another incident: its message, and the button stays to try again.
  await device(ready, { error: 'busy', message: 'The device is explaining another incident. Try again in a minute.' }, 503);
  await card.locator('button', { hasText: 'Explain this incident' }).click();
  ok(await seen(card.locator('text=The device is explaining another incident.'), 5000) && await vis(card.locator('button', { hasText: 'Try again' })), 'busy: the device’s message and a way to try again');

  // A request the device refuses (no token accepted): its own sentence.
  await device(ready, { error: 'forbidden', message: 'Refused: this request did not come from this device\'s page with the session\'s CSRF header (X-HQ-CSRF).' }, 403);
  await card.locator('button', { hasText: 'Explain this incident' }).click();
  ok(await seen(card.locator('text=Refused: this request did not come from this device'), 5000) && !(await vis(card.locator('blockquote'))), 'refused: the device’s sentence as it is, no answer');
}
