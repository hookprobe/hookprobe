// The theme: dark unless the operator chose light or "system"; the choice is kept in this browser, is drawn before the
// first paint, and can be made on a phone too. A blocked verdict is grey: the work is done, so it is neither good nor bad news.
export default async function (t) {
  const { page, ok, go } = t;
  const now = () => page.evaluate(() => ({
    theme: document.documentElement.getAttribute('data-theme'), scheme: getComputedStyle(document.documentElement).colorScheme,
    bar: document.querySelector('meta[name="theme-color"]').content.toLowerCase(), page: getComputedStyle(document.documentElement).backgroundColor,
    canvas: getComputedStyle(document.documentElement).getPropertyValue('--hp-color-surface-canvas').trim().toLowerCase() }));
  const choose = async (label) => {
    await page.click('.identity-btn'); await page.waitForTimeout(150);
    await page.locator('[role="menuitemradio"]', { hasText: label }).click(); await page.waitForTimeout(150);
    await page.mouse.click(700, 600);
  };

  await page.emulateMedia({ colorScheme: 'light' });
  await go('/');
  const first = await now();
  ok(first.theme === 'dark' && first.scheme === 'dark', `without a choice the page is dark, whatever the system asks for (${first.theme}, ${first.scheme})`);

  await choose('Light');
  const light = await now();
  ok(light.theme === 'light' && light.scheme === 'light' && light.page !== first.page, `Light draws the light theme (${first.page} to ${light.page})`);
  ok(light.bar === light.canvas && light.bar !== first.bar, `the browser's own bars follow (${first.bar} to ${light.bar})`);

  // Emerald and Sunlit Clay are too pale for white (2.2:1 and 1.8:1), so a shape in one of them needs an edge of 3:1,
  // and words never wear them. Drawn here in every state, since sample data shows only a few.
  const pale = await page.evaluate(() => {
    const rgb = (s) => (s.match(/rgba?\([^)]*\)/)?.[0].match(/[\d.]+/g) ?? [0, 0, 0, 0]).map(Number);
    const lum = (c) => c.slice(0, 3).map((v) => (v / 255 <= 0.04045 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4)).reduce((a, v, i) => a + v * [0.2126, 0.7152, 0.0722][i], 0);
    const ratio = (c, b) => { const [x, y] = [lum(c), lum(b)]; return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
    const white = [255, 255, 255], bad = [];
    const box = document.createElement('div'); box.style.background = '#fff'; document.body.append(box);
    for (const html of ['<i class="dev-dot">', '<i class="det-eng-dot">', '<i class="shell-rail-dot">', '<i class="shell-rail-dot is-degraded">', '<b class="tb-count">3</b>',
      '<i class="qs-band-dot qs-band-dot--GREEN">', '<i class="qs-band-dot qs-band-dot--AMBER">', '<p class="qs-band qs-band--GREEN">x</p>', '<p class="qs-band qs-band--AMBER">x</p>',
      '<i class="story-dot story-dot--detection">', '<i class="story-dot story-dot--response">', '<i class="setup-orb setup-orb--done">', '<div class="setup-meter"><span class="is-on">',
      '<p class="organism-pill"><i class="organism-pill-dot">', '<p class="organism-pill organism-pill--needs-attention"><i class="organism-pill-dot">', '<p class="hp-banner hp-banner--sample">x</p>', '<b class="l0-chip is-on">x</b>']) {
      box.innerHTML = html;
      let e = box; while (e.firstElementChild) e = e.firstElementChild;
      const s = getComputedStyle(e), fill = rgb(s.backgroundColor), side = s.borderLeftWidth !== '0px' ? rgb(s.borderLeftColor) : null, ring = /inset/.test(s.boxShadow) ? rgb(s.boxShadow) : null;
      const best = Math.max(fill[3] === 0 ? 1 : ratio(fill, white), side ? ratio(side, white) : 1, ring ? ratio(ring, white) : 1);
      if (best < 3) bad.push(`${html} ${best.toFixed(2)}`);
      if (e.textContent && ratio(rgb(s.color), fill[3] === 0 || fill[3] < 1 ? white : fill) < 4.5) bad.push(`${html} words`);
    }
    box.remove(); return bad;
  });
  ok(pale.length === 0, `on white, every status shape has an edge that can be seen and every word can be read (${pale.join('; ') || 'all'})`);

  // Drawn by the script in the page's head (the build moves it to inline-*.js): the app itself is kept from loading.
  const app = /\/_astro\/(?!inline-)[^/]*\.js/;
  await page.route(app, (r) => r.abort());
  await go('/observe/events', 200);
  ok((await now()).theme === 'light', 'the choice is kept on the next page and drawn before the app starts');
  await page.unroute(app);

  await go('/');
  await choose('System');
  ok((await now()).theme === 'light', 'System follows a light system');
  await page.emulateMedia({ colorScheme: 'dark' }); await page.waitForTimeout(200);
  ok((await now()).theme === 'dark', 'System follows the system when it turns dark, without a reload');

  await page.click('.identity-btn'); await page.waitForTimeout(150);
  const marked = await page.$$eval('[role="menuitemradio"]', (els) => els.map((e) => [e.textContent.trim(), e.getAttribute('aria-checked')]));
  ok(marked.length === 3 && marked.filter((m) => m[1] === 'true').map((m) => m[0]).join() === 'System', `the menu marks the choice in force (${JSON.stringify(marked)})`);

  await page.setViewportSize({ width: 390, height: 844 });
  await go('/');
  const who = await page.locator('.identity-avatar').boundingBox();
  ok(who && who.width >= 16 && who.x + who.width <= 390, 'the account button can be seen on a phone');
  await choose('Dark');
  ok((await now()).theme === 'dark', 'the theme can be chosen on a phone');
  await page.setViewportSize({ width: 1440, height: 900 });

  const grey = await page.evaluate(() => {
    const e = document.createElement('span'); e.className = 'v--blocked'; document.body.append(e);
    const c = getComputedStyle(e).color; e.style.color = 'var(--hp-color-status-inactive-fg)';
    const same = getComputedStyle(e).color === c; e.remove(); return same;
  });
  ok(grey, 'a blocked verdict is drawn in the inactive grey, not in the healthy green');
}
