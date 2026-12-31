// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Detect on a device that keeps detecting (/detect/feed, DetectApp.tsx), where the trace of a detection starts
// (docs/design/follow-the-packet.md). The list is read again with every new detection (detectLive.ts).
//  - a new detection is shown on top, and the cards that were there are kept, not drawn again;
//  - so the keyboard stays on the link it was on, and a reading changes only the text of a card;
//  - an answer to "Was this right?" that is half given is not thrown away, and is stored for its own detection;
//  - a label that the device holds, or changes, is shown;
//  - a filter takes cards away and brings them back; nothing is written but the one label.
export default async function (t) {
  const { page, ok, go, vis, seen } = t;
  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const now = Math.floor(Date.now() / 1000);
  // The two that are there at the start are medium, the ones that arrive are high.
  const det = (n, extra = {}) => ({ id: `det:heqk:${n}`, ts: now - 600 + n, rule_id: 150, rule_msg: `Slow address sweep ${n}`, category: 'scan', severity: n <= 2 ? 3 : 2, mitre: 'T1046',
    src_ip: '10.99.0.7', dst_ip: '203.0.113.9', dst_port: 8443, confidence: 0.8, ...extra });
  let list = [det(2), det(1)];
  const change = (n, extra) => { list = list.map((d) => (d.id === `det:heqk:${n}` ? { ...d, ...extra } : d)); };
  const asked = [], posts = [];
  // The page's one live stream, which the spec speaks through.
  await page.addInitScript(() => { window.EventSource = class extends EventTarget { static CLOSED = 2; readyState = 1; constructor() { super(); window.__stream = this; } close() {} }; });
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname, m = r.request().method();
    asked.push(`${m} ${p}`);
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone', capabilities: ['ids'] }));
    if (p === '/api/capabilities') return r.fulfill(json({ source: 'manifest', schema: 2, granted: ['ids'], graph_labels: true, denied: {} }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'tok-3', next_seq: 2 }));
    if (p === '/api/detections') return r.fulfill(json({ count: list.length, detections: list }));
    if (p === '/api/engines') return r.fulfill(json({ engines: [] }));
    if (p === '/api/incidents') return r.fulfill(json({ count: 0, incidents: [] }));
    if (p === '/api/graph/label' && m === 'POST') { posts.push(Object.fromEntries(new URLSearchParams(r.request().postData() || ''))); return r.fulfill(json({ ok: true, kept: 'until restart' })); }
    return r.fulfill(json({}, 404));
  });
  const cards = page.locator('[aria-label="Detections"] article');
  const card = (n) => page.locator('article', { hasText: `Slow address sweep ${n}` });
  const text = async (loc) => (await loc.first().innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
  // A detection arrives: the stream names it, as heqk does with its newest five, and the page reads the list again.
  const arrive = async (n) => {
    list = [det(n), ...list];
    await page.evaluate((data) => window.__stream.dispatchEvent(new MessageEvent('update', { data })), JSON.stringify({ detections: list.slice(0, 5), incidents: [], qsecbit: [] }));
    return seen(card(n), 5000);
  };

  t.at = 'detect on a device: cards through a reading';
  await go('/detect/feed', 1800);
  ok(await seen(card(1), 5000) && await cards.count() === 2, 'detect: the two detections the device holds, a card each');
  const link = card(1).locator('a', { hasText: 'Follow the packet' });
  ok(await link.getAttribute('href') === '/investigate/trace?id=det%3Aheqk%3A1', `detect: a card leads to the trace of its own detection (${await link.getAttribute('href')})`);
  await card(1).evaluate((el) => { el.dataset.kept = '1'; });
  await link.evaluate((el) => { el.dataset.kept = '1'; el.focus(); });
  change(1, { confidence: 0.6 });
  ok(await arrive(3) && (await text(cards)).includes('Slow address sweep 3'), 'detect: a new detection is shown, on top');
  ok(await card(1).getAttribute('data-kept') === '1', 'detect: a card that was there is kept, not drawn again');
  const said = (await text(card(1))).match(/confidence \d+%/)?.[0];
  ok(said === 'confidence 60%', `detect: the reading changes the text of a kept card (“${said}”, was 80%)`);
  // The element itself: when a focused link is taken away, `body` has the focus, and its text holds every card.
  ok(await page.evaluate(() => { const a = document.activeElement; return !!a && a.matches('a.hp-btn') && a.dataset.kept === '1' && a.getAttribute('href').endsWith('det%3Aheqk%3A1'); }),
    'detect: a new detection does not take the keyboard focus away');

  t.at = 'detect on a device: an answer half given';
  const mine = card(2).locator('[data-owner-label]');
  await mine.locator('button', { hasText: 'Was this right?' }).click();
  await mine.locator('button', { hasText: 'No, a false alarm' }).click();
  ok(await vis(mine.locator('button', { hasText: 'It is my own device' })) && posts.length === 0, 'label: a false alarm is chosen and its reasons are offered; nothing is sent yet');
  ok(await arrive(4) && await vis(mine.locator('button', { hasText: 'It is my own device' })), 'label: a new detection does not throw the half-given answer away');
  await mine.locator('button', { hasText: 'It is my own device' }).click();
  ok(await seen(mine.locator('text=You marked this as a false alarm: it is my own device.'), 5000) && posts.length === 1 && posts[0].target === 'det:heqk:2' && posts[0].verdict === 'wrong' && posts[0].reason === 'own_device',
    `label: stored once, for its own detection (${posts.map((p) => p.target).join() || 'nothing sent'})`);
  // The device now holds the label and writes it with every answer.
  change(2, { label: { verdict: 'wrong', reason: 'own_device', at: now, clock: true } });
  ok(await arrive(5) && await vis(mine.locator('text=You marked this as a false alarm: it is my own device.')) && await vis(mine.locator('button', { hasText: 'Change' })), 'label: the label the device holds is shown after the next reading');
  await mine.locator('button', { hasText: 'Change' }).click();
  ok(await arrive(6) && await vis(mine.locator('button', { hasText: 'Not sure' })), 'label: the same label written anew does not close a change that is under way');
  // Changed somewhere else, in another window.
  change(2, { label: { verdict: 'right', reason: 'real_attack', at: now + 5, clock: true } });
  ok(await arrive(7) && await seen(mine.locator('text=You marked this as right: a real attack.'), 5000) && posts.length === 1, 'label: a label that changes on the device is shown, and nothing more is sent');

  t.at = 'detect on a device: the filter';
  await card(7).evaluate((el) => { el.dataset.kept = '1'; });
  await page.locator('[aria-label="Severity"] button', { hasText: 'High' }).click();
  ok(await cards.count() === 5 && !(await vis(card(1))) && await card(7).getAttribute('data-kept') === '1', `detect: the filter takes the medium cards away and keeps the others (${await cards.count()} cards)`);
  await page.locator('[aria-label="Severity"] button', { hasText: 'All' }).click();
  ok(await cards.count() === 7 && await vis(card(1)) && (await text(card(2))).includes('You marked this as right'), `detect: without the filter all are back, with their labels (${await cards.count()} cards)`);

  const wrote = asked.filter((a) => !a.startsWith('GET '));
  ok(wrote.join() === 'POST /api/graph/label', `only the label is written (${wrote.join(', ') || 'nothing'})`);
}
