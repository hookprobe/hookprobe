// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// "Follow the packet" (/investigate/trace, TraceApp.tsx; docs/design/follow-the-packet.md): the demo journeys.
//  - answered, blocked, looked up and flagged, many hops, a hop nobody saw, late and repeated records;
//  - a point runs along a step when the timeline moves: full where it was seen, hollow where concluded, none where not seen;
//  - picture, timeline and details share one selection; playback both ways; filters; the picture stands at full size, and a
//    path that is too wide for that comes with the gateway's own steps folded;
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
  const width = (cls) => page.locator(`.jc-pic .jw--${cls} .jw-line`).first().evaluate((e) => getComputedStyle(e).strokeWidth);
  ok(await page.locator('.jc-pic .jw-core').count() === 1 && await width('verified') !== await width('observed'), 'lines: verified is a double line, observed a single one');
  const room = () => page.locator('.jc-view').evaluate((e) => e.scrollWidth - e.clientWidth);
  ok(/100%/.test(await text('.jc-tools')) && await room() <= 0, 'layout: six boxes stand at full size, so no word is smaller than 11 px');
  ok(await page.locator('.jn--destination').evaluate((e) => { const c = getComputedStyle(e); return c.borderRightWidth === c.borderLeftWidth; }), 'layout: the destination has the same edge as every box');
  const chip = (name) => page.locator('.tr-classes .l0-chip', { hasText: name }).evaluate((e) => { const c = getComputedStyle(e); return { h: e.getBoundingClientRect().height, line: c.borderTopColor, fill: c.backgroundColor }; });
  const chipOn = await chip('Inferred');
  await page.click('.tr-classes .l0-chip:has-text("Inferred")');
  const chipOff = await chip('Inferred');
  await page.click('.tr-classes .l0-chip:has-text("Inferred")');
  ok(chipOn.h < 36 && chipOn.line === chipOff.line && chipOn.fill !== chipOff.fill, 'evidence filters: "on" is a quiet background, not a bright edge');
  ok(/First recorded \d\d:\d\d:\d\d/.test(await details()) && /demo:106/.test(await details()), 'box details: when it was recorded and by which records');
  await shot('demo-answered', true);

  t.at = 'one selection';
  await row('translated').click(); await page.waitForTimeout(150);
  ok(await step('translated').getAttribute('aria-pressed') === 'true' && /Step: translated/i.test(await details()), 'timeline → picture and details');
  ok(await step('reached').evaluate((e) => e.classList.contains('js--off')) && !(await step('sent to').evaluate((e) => e.classList.contains('js--off'))), 'path highlight: steps after this moment are faint, steps before it are not');
  await step('sent out').click(); await page.waitForTimeout(150);
  ok(await row('sent out').getAttribute('aria-current') === 'step', 'picture → timeline');
  const d = await details();
  ok(/Observed/.test(d) && /Direction Way out/.test(d) && /95%/.test(d) && /Interface counter/.test(d) && /demo:104/.test(d) && /Why this step is drawn/i.test(d), 'step details: class, direction, confidence, source, record and reason');
  ok(/Way out · source: Interface counter/i.test(await row('sent out').innerText()) && /Way back/i.test(await row('answered').innerText()), 'timeline: each step says which way it ran and who recorded it');

  t.at = 'moving point';
  // The animation is held at its start, so the check does not depend on how fast this machine draws.
  await page.evaluate(() => { const a = Element.prototype.animate; window.__runs = []; Element.prototype.animate = function (k, o) { const r = a.call(this, k, o); window.__runs.push({ hollow: this.classList.contains('jc-dot--hollow'), ms: o.duration, easing: o.easing, x: k.map((f) => parseFloat(f.transform.slice(10))) }); return r; }; });
  const runs = async (act) => { await page.evaluate(() => { window.__runs = []; }); await act(); await page.waitForTimeout(120); return page.evaluate(() => window.__runs); };
  await row('translated').click();
  const on = await runs(() => button('Step on').click());
  ok(on.length === 1 && !on[0].hollow && on[0].x.at(-1) > on[0].x[0] && on[0].ms > 0 && on[0].ms <= 480, 'moving point: one step on, along the line, full where it was seen');
  ok(/cubic-bezier/.test(on[0].easing), 'moving point: the brand\'s standard curve');
  await row('translated').click();
  await page.evaluate(() => { window.__hold = Element.prototype.animate; Element.prototype.animate = function (k, o) { const r = window.__hold.call(this, k, o); r.pause(); window.__held = r; return r; }; });
  await button('Step on').click(); await page.waitForTimeout(80);
  const isOff = () => node('Main uplink').evaluate((e) => e.classList.contains('jn--off'));
  const under = await isOff();
  await page.evaluate(() => { window.__held.finish(); Element.prototype.animate = window.__hold; }); await page.waitForTimeout(80);
  ok(under && !(await isOff()), 'moving point: the next box lights up when it arrives, not when it leaves');
  const back = await runs(() => button('Step back').click());
  ok(back.length === 1 && back[0].x.at(-1) < back[0].x[0], 'moving point: one step back runs the other way');
  await row('sent out').click();
  const guess = await runs(() => button('Step on').click());
  ok(guess.length === 1 && guess[0].hollow, 'moving point: hollow where the step is only concluded');
  ok((await runs(() => button('First').click())).length === 0, 'moving point: a jump moves nothing');
  await page.emulateMedia({ reducedMotion: 'reduce' });
  ok((await runs(() => button('Step on').click())).length === 0 && await page.inputValue('.jt-range input') === '1', 'less motion asked for: the step is taken and nothing travels');
  await page.emulateMedia({ reducedMotion: 'no-preference' });
  await page.selectOption('.jt-speed select', '4');
  const fast = await runs(async () => { await button('First').click(); await button('Play').click(); await page.waitForTimeout(700); await button('Pause').click(); });
  ok(fast.length >= 1 && fast.every((r) => r.ms <= 200), 'moving point: at 4× it is done before the next step');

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
  ok(await step('let through at first').evaluate((e) => e.classList.contains('js--off')) && await page.locator('.js').count() === 5, 'filter: a class fades, no step disappears');
  t.at = 'demo: unknown hop';
  ok(/No answer seen/.test(await facts()) && !/Answered|Sent,/.test(await facts()), 'demo 4: neither sending nor delivery is claimed');
  ok(/Not seen/.test(await step('not seen').innerText()), 'demo 4: the unknown hop says so');
  await step('not seen').click(); await page.waitForTimeout(100);
  ok(/Records None/.test(await details()) && /Time Not reported/.test(await details()), 'demo 4: no record and no time are made up');
  await row('sent out').click(); await page.evaluate(() => { window.__n = 0; const a = Element.prototype.animate; Element.prototype.animate = function (...x) { window.__n += 1; return a.apply(this, x); }; });
  await button('Step on').click(); await page.waitForTimeout(120);
  ok(await step('not seen').getAttribute('aria-pressed') === 'true' && await page.evaluate(() => window.__n) === 0, 'demo 4: nothing travels along a step that nobody saw');
  await shot('demo-unknown', true);

  t.at = 'demo: blocked';
  await go('/investigate/trace/?demo=blocked', 1500);
  ok(/Blocked here/.test(await facts()) && await page.locator('.jn--blocked').count() === 1 && !(await page.locator('.jn--destination').count()), 'demo 2: it ends at the decision, no destination is drawn');
  ok(/Isolated for 1 hour/.test(await details()) && /Heading for 198\.51\.100\.23:443/.test(await details()), 'demo 2: the decision is explained at once and names where it was going');
  ok(await page.locator('a:has-text("Open incident")').getAttribute('href') === '/investigate/INC-0142', 'demo 2: opens its incident');
  const css = (sel, p) => page.locator(sel).first().evaluate((e, k) => getComputedStyle(e)[k], p);
  const token = (n) => page.evaluate((k) => { const s = document.createElement('span'); s.style.color = `var(${k})`; document.body.append(s); const c = getComputedStyle(s).color; s.remove(); return c; }, n);
  ok(await css('.jn--blocked .jn-stop', 'backgroundColor') === await token('--hp-color-status-inactive'), 'demo 2: a block is grey, because the work is done (DESIGN.md)');
  ok(await page.locator('.jn--blocked').evaluate((e) => { const b = e.getBoundingClientRect(); return [...e.querySelectorAll('.jn-kind, .jn-title, .jn-stop')].every((x) => { const r = x.getBoundingClientRect(); return r.top >= b.top && r.bottom <= b.bottom && x.scrollHeight <= x.clientHeight + 1; }); }), 'demo 2: the words on the blocked box are whole');
  ok(await vis(page.locator('.jn-sev.sev--high:has-text("HIGH")')) && /Severity High/.test(await details()), 'demo 2: how serious the rule is stands on its box and in the details');
  await shot('demo-blocked', true);

  t.at = 'demo: looked up, then flagged';
  await go('/investigate/trace/?demo=flagged', 1500);
  ok((await page.locator('.jt-row b').allInnerTexts()).join() === 'looked up,then connected,matched,let through,sent out,reached,answered', 'demo 6: lookup, connection, detection, decision and outcome, in that order');
  ok(await step('then connected').evaluate((e) => /Inferred/.test(e.innerText)) && await vis(page.locator('.jn-sev.sev--medium')), 'demo 6: the lookup is joined only as inferred, and the rule shows its severity');
  await shot('demo-flagged', true);

  const inView = (verb) => step(verb).evaluate((e) => { const v = e.closest('.jc-view').getBoundingClientRect(), b = e.getBoundingClientRect(); return b.left >= v.left && b.right <= v.right; });

  t.at = 'demo: many hops';
  await go('/investigate/trace/?demo=multihop', 1500);
  const times = await page.locator('.jt-row:not(:has-text("other path")) .jt-time').allInnerTexts();
  ok(times.length === 8 && times.every((x) => /^\d\d:\d\d:\d\d/.test(x)), 'demo 3: every hop taken has a time');
  ok(/Observed/.test(await step('received by').innerText()) && /HookProbe node/i.test(await node('Building gateway').innerText()) && /Inferred/.test(await step('next hop').innerText()), 'demo 3: a second HookProbe node saw it; the router after it is only inferred');
  ok(await page.locator('.jw--alt').count() === 2 && /could use/.test(await text('section[aria-label="Related"]')), 'demo 3: the other path is drawn beside and listed');
  const css2 = (cls, k) => page.locator(`.jc-pic .jw--${cls} .jw-line`).first().evaluate((e, p) => getComputedStyle(e)[p], k);
  ok(await css2('declared', 'strokeDasharray') !== 'none' && parseFloat(await css2('declared', 'strokeWidth')) < parseFloat(await css2('inferred', 'strokeWidth')), 'lines: only stated is broken too, and thinner than concluded');
  ok(/Show the steps/.test(await text('.jc-foot')) && /2 steps inside/.test(await node('This gateway').innerText()) && await room() <= 0 && /100%/.test(await text('.jc-tools')), 'long path: comes folded, at full size, and fits');
  await shot('demo-multihop', true);
  ok(!(await vis(page.locator('.jc-more'))), 'long path: folded, nothing says that it goes on');
  await page.click('button:has-text("Show the steps")'); await page.waitForTimeout(150);
  ok(await vis(page.locator('.jc-more')) && await room() > 0, 'long path: opened, it keeps its size and says that it goes on');
  await page.click('.jc-tools button:has-text("Fit")'); await page.waitForTimeout(150);
  ok(await room() <= 0 && !/100%/.test(await text('.jc-tools')), 'long path: Fit shows all of it, smaller, because the reader asked');
  await page.click('button:has-text("Fold the steps")'); await page.waitForTimeout(150);
  await button('First').click(); await row('translated').click(); await page.waitForTimeout(150);
  ok(await step('translated').getAttribute('aria-pressed') === 'true' && await inView('translated'), 'long path: a step inside the folded gateway opens it and is in view');
  await button('First').click(); await page.waitForTimeout(150);
  const first = await inView('sent to');
  await row('reached').click(); await page.waitForTimeout(150);
  ok(first && await inView('reached'), 'long path: the chosen step is brought into view');

  t.at = 'demo: late';
  await go('/investigate/trace/?demo=late', 1500);
  ok(/1 repeated record counted once · 1 late record put in time order/.test(await text('section[aria-label="Timeline"]')), 'demo 5: late and repeated records are stated');
  ok(/Dropped here/.test(await facts()) && await page.locator('.jn--dropped').count() === 1 && !(await page.locator('.jn--blocked').count()), 'demo 5: dropped is not shown as blocked');

  t.at = 'narrow window';
  await page.setViewportSize({ width: 1180, height: 900 });
  await go('/investigate/trace/?demo=answered', 1500);
  ok(await page.locator('.jn').count() === 4 && /Show the steps/.test(await text('.jc-foot')) && /100%/.test(await text('.jc-tools')), 'narrow window: folded in place of smaller words');
  await page.click('button:has-text("Show the steps")'); await page.waitForTimeout(150);
  ok(await page.locator('.jn').count() === 6, 'narrow window: the operator\'s word holds');
  await go('/investigate/trace/?demo=flagged', 1500);
  ok(await vis(page.locator('.jn-place', { hasText: 'This gateway' }).locator('.jn-sev.sev--medium')), 'narrow window: the folded gateway shows the severity of the rule inside it');
  await go('/investigate/trace/?demo=blocked', 1500);
  ok(await page.locator('.jn--blocked').count() === 1 && /Isolated for 1 hour/.test(await details()), 'narrow window: a stop is never folded out of sight');

  t.at = 'phone';
  await page.setViewportSize({ width: 390, height: 844 });
  for (const k of ['multihop', 'flagged', 'blocked']) {
    await go(`/investigate/trace/?demo=${k}`, 1500);
    const tops = await page.locator('.jn:not(.jn--alt)').evaluateAll((e) => e.map((x) => x.getBoundingClientRect().top));
    const fits = await page.evaluate(() => { const v = document.querySelector('.jc-view'); return v.scrollWidth <= v.clientWidth && document.documentElement.scrollWidth <= innerWidth; });
    ok(tops.every((y, i) => i === 0 || y > tops[i - 1]) && fits, `phone (${k}): top to bottom, inside the screen`);
    await shot(`phone-${k}`, true);
  }
  await page.setViewportSize({ width: 1440, height: 900 });
}
