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
