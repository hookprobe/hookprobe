// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet" (/investigate/trace, TraceApp.tsx; docs/design/follow-the-packet.md): the demo journeys.
//  - answered, blocked, many hops, a hop nobody saw, late and repeated records;
//  - picture, timeline and details share one selection; playback both ways; folding; filters;
//  - a phone gets the path from top to bottom. A device's own rows: follow-the-packet-device.mjs.
export default async function (t) {
  const { page, ok, go, vis, seen, shot } = t;
  const node = (text) => page.locator('.jn', { hasText: text });
  const step = (verb) => page.locator('.js', { has: page.locator('.js-verb', { hasText: new RegExp(`^${verb}$`) }) });
  const row = (verb) => page.locator('.jt-row', { has: page.locator('b', { hasText: new RegExp(`^${verb}$`) }) });
  const text = async (sel) => (await page.locator(sel).first().innerText().catch(() => '')).replace(/\s+/g, ' ');
  const details = () => text('section[aria-label="Details"]');
  const facts = () => text('.tr-facts');
  const button = (name) => page.locator('section[aria-label="Timeline"] button', { hasText: new RegExp(`^${name}$`) });

  // ── demo journeys (no device answers) ──────────────────────────────────────────────────────────
  t.at = 'demo: answered';
  await go('/investigate/trace/?demo=answered', 1800);
  ok(/DEMO DATA/.test(await text('.tr-head')), 'demo: the trace itself says DEMO DATA');
  ok(await page.locator('.jn').count() === 6 && await page.locator('.js').count() === 6, 'demo 1: six boxes and six steps');
  ok(/Answered/.test(await facts()) && /5 of 6 steps seen, 1 inferred/.test(await facts()), 'demo 1: the end and the evidence are stated');
  const order = await page.locator('.jn').evaluateAll((e) => e.map((x) => x.getBoundingClientRect().left));
  ok(order.every((x, i) => i === 0 || x > order[i - 1]), 'layout: the path runs left to right');
  const line = (cls) => page.locator(`.jc-pic .jw--${cls} .jw-line`).first().evaluate((e) => getComputedStyle(e).strokeDasharray);
  ok(await line('observed') === 'none' && await line('inferred') !== 'none', 'lines: seen is solid, inferred is dashed');
  await shot('demo-answered', true);

  t.at = 'one selection';
  await row('translated').click(); await page.waitForTimeout(150);
  ok(await step('translated').getAttribute('aria-pressed') === 'true' && /Step: translated/i.test(await details()), 'timeline → picture and details');
  ok(await step('reached').evaluate((e) => e.classList.contains('js--off')) && !(await step('sent to').evaluate((e) => e.classList.contains('js--off'))), 'path highlight: steps after this moment are faint, steps before it are not');
  await step('sent out').click(); await page.waitForTimeout(150);
  ok(await row('sent out').getAttribute('aria-current') === 'step', 'picture → timeline');
  const d = await details();
  ok(/Observed/.test(d) && /95%/.test(d) && /Interface counter/.test(d) && /demo:104/.test(d) && /Why this step is drawn/i.test(d), 'step details: class, confidence, source, record and reason');

  t.at = 'playback';
  await button('First').click(); await page.selectOption('.jt-speed select', '4');
  await button('Play').focus(); await page.keyboard.press('Enter');
  ok(await seen(button('Pause'), 2000) && await button('Pause').evaluate((e) => e === document.activeElement), 'playback: Play turns into Pause and keeps the keyboard');
  await page.waitForTimeout(700); await button('Pause').click();
  const at1 = Number(await page.inputValue('.jt-range input'));
  await page.waitForTimeout(600);
  ok(at1 > 0 && Number(await page.inputValue('.jt-range input')) === at1, 'playback: it moves, and Pause holds it');
  await button('Step back').click();
  ok(Number(await page.inputValue('.jt-range input')) === at1 - 1, 'playback: one step back');
  await button('Last').click(); await button('Play back').click(); await page.waitForTimeout(2200);
  ok(Number(await page.inputValue('.jt-range input')) === -1 && await vis(button('Play')), 'playback: backwards to the start, then it stops');

  t.at = 'fold';
  await page.click('button:has-text("Fold the steps inside this gateway")'); await page.waitForTimeout(150);
  ok(await page.locator('.jn').count() === 4 && /2 steps inside/.test(await node('This gateway').innerText()), 'fold: the gateway is one box that says what is inside');
  await row('translated').click(); await page.waitForTimeout(150);
  ok(await page.locator('.jn').count() === 6 && await step('translated').getAttribute('aria-pressed') === 'true', 'fold: choosing a hidden step opens the box again');
  await node('Security checks').click(); await page.click('button:has-text("What came before")'); await page.waitForTimeout(100);
  ok(await step('translated').evaluate((e) => e.classList.contains('js--off')) && !(await step('checked by').evaluate((e) => e.classList.contains('js--off'))), 'before / after: only the way to this box stays lit');

  t.at = 'filter';
  await go('/investigate/trace/?demo=unknown', 1500);
  await page.click('.l0-chip:has-text("Inferred")'); await page.waitForTimeout(100);
  ok(await step('let through').evaluate((e) => e.classList.contains('js--off')) && await page.locator('.js').count() === 5, 'filter: a class fades, no step disappears');
  t.at = 'demo: unknown hop';
  ok(/Sent, no answer seen/.test(await facts()) && !/Answered/.test(await facts()), 'demo 4: delivery is not claimed');
  ok(/Not seen/.test(await step('not seen').innerText()), 'demo 4: the unknown hop says so');
  await step('not seen').click(); await page.waitForTimeout(100);
  ok(/Records None/.test(await details()) && /Time Not reported/.test(await details()), 'demo 4: no record and no time are made up');
  await shot('demo-unknown', true);

  t.at = 'demo: blocked';
  await go('/investigate/trace/?demo=blocked', 1500);
  ok(/Blocked here/.test(await facts()) && await page.locator('.jn--blocked').count() === 1 && !(await page.locator('.jn--destination').count()), 'demo 2: it ends at the decision, no destination is drawn');
  ok(/Isolated for 1 hour/.test(await details()) && /Heading for 198\.51\.100\.23:443/.test(await details()), 'demo 2: the decision is explained at once and names where it was going');
  ok(await page.locator('a:has-text("Open incident")').getAttribute('href') === '/investigate/INC-0142', 'demo 2: opens its incident');
  await shot('demo-blocked', true);

  t.at = 'demo: many hops';
  await go('/investigate/trace/?demo=multihop', 1500);
  const times = await page.locator('.jt-row:not(:has-text("other path")) .jt-time').allInnerTexts();
  ok(times.length === 8 && times.every((x) => /^\d\d:\d\d:\d\d/.test(x)), 'demo 3: every hop taken has a time');
  ok(await page.locator('.jw--alt').count() === 2 && /could use/.test(await text('section[aria-label="Related"]')), 'demo 3: the other path is drawn beside and listed');
  await shot('demo-multihop', true);
  await button('First').click(); await page.waitForTimeout(150);
  const inView = (verb) => step(verb).evaluate((e) => { const v = e.closest('.jc-view').getBoundingClientRect(), b = e.getBoundingClientRect(); return b.left >= v.left && b.right <= v.right; });
  const first = await inView('sent to');
  await row('reached').click(); await page.waitForTimeout(150);
  ok(first && await inView('reached'), 'long path: the chosen step is brought into view');

  t.at = 'demo: late';
  await go('/investigate/trace/?demo=late', 1500);
  ok(/1 repeated record counted once · 1 late record put in time order/.test(await text('section[aria-label="Timeline"]')), 'demo 5: late and repeated records are stated');
  ok(/Dropped here/.test(await facts()) && await page.locator('.jn--dropped').count() === 1 && !(await page.locator('.jn--blocked').count()), 'demo 5: dropped is not shown as blocked');

  t.at = 'phone';
  await page.setViewportSize({ width: 390, height: 844 });
  for (const k of ['multihop', 'blocked']) {
    await go(`/investigate/trace/?demo=${k}`, 1500);
    const tops = await page.locator('.jn:not(.jn--alt)').evaluateAll((e) => e.map((x) => x.getBoundingClientRect().top));
    const fits = await page.evaluate(() => { const v = document.querySelector('.jc-view'); return v.scrollWidth <= v.clientWidth && document.documentElement.scrollWidth <= innerWidth; });
    ok(tops.every((y, i) => i === 0 || y > tops[i - 1]) && fits, `phone (${k}): top to bottom, inside the screen`);
    await shot(`phone-${k}`, true);
  }
  await page.setViewportSize({ width: 1440, height: 900 });
}
