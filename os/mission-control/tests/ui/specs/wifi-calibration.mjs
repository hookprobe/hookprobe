// ADR 0073 / gap G56: the "Channel calibration" card reports only what the device's /api/wifi/calibration says. In
// preview (no device answers) it must not appear at all — no invented schedule, history or "Check now" button.
// On a device: the weekly check is skipped while devices are in use; "Check now" is not (hal::ari `evaluate`: the idle gate
// leaves the operator's trigger out), so what the owner approves says that devices leave the Wi-Fi for a moment.
// A channel that the owner chose is kept by the check (the kernel's reason `owner_channel`): the row says so in words.
export default async function (t) {
  const { page, ok, go, seen } = t;
  await go('/network/wifi', 1500);
  const card = await page.locator('[aria-label="Channel calibration"]').count();
  ok(card === 0, 'Wi-Fi calibration: no card in preview (nothing invented without a device)');
  const text = await page.locator('main').innerText();
  ok(!/Check now|No check has run|Weekly, Sunday/.test(text), 'Wi-Fi calibration: no sample schedule or history text in preview');
  ok(/Wi-Fi/.test(text), 'Wi-Fi settings still render around it');

  const json = (b, s = 200) => ({ status: s, contentType: 'application/json', body: JSON.stringify(b) });
  const sent = [];
  // 0xe02a: channel 36, 80 MHz, 5 GHz. The check still names the best channel; it keeps the one that the owner chose.
  const kept = { at: Math.floor(Date.now() / 1000) - 3600, trigger: 'scheduled', from: 0xe02a, quality: 'modelled', candidates: 3, active_clients: 0,
    current: { lo: 1, hi: 2 }, best: { chanspec: 0xe03a, lo: 3, hi: 4 }, decision: 'keep', reason: 'owner_channel', outcome: null };
  await page.route('**/api/**', (r) => {
    const p = new URL(r.request().url()).pathname;
    if (p === '/api/health') return r.fulfill(json({ substrate: 'heqk', mode: 'standalone' }));
    if (p === '/api/session') return r.fulfill(json({ csrf: 'x', next_seq: 1 }));
    if (p === '/api/wifi/calibration') return r.fulfill(json({ enabled: true, busy: false, window: { period_days: 7, dow: 0, start_min: 180, window_min: 60, tz_offset_s: 0 }, calibration: { seq: 1, records: [kept], months: [] } }));
    if (p === '/api/wifi/calibrate') { sent.push(Object.fromEntries(new URLSearchParams(r.request().postData() ?? ''))); return r.fulfill(json({ ok: true })); }
    return r.fulfill(json({}, 404));
  });
  await go('/network/wifi', 800);
  const live = page.locator('[aria-label="Channel calibration"]');
  ok(await seen(live, 5000) && /Weekly, Sunday 03:00 UTC.*skipped while devices are busy/.test(await live.innerText()), 'on a device: the weekly check, and that it waits for a quiet hour');
  ok(/scheduled: kept ch 36 · 80 MHz · 5 GHz — you chose this channel/.test(await live.innerText()) && !/owner_channel/.test(await live.innerText()),
    'a channel that the owner chose: the check kept it, and the row says why in words');
  await live.getByRole('button', { name: 'Check now' }).click();
  const sheet = page.locator('[role=dialog]', { hasText: 'Check the Wi-Fi channel now?' });
  const said = (await seen(sheet, 4000)) ? await sheet.innerText() : '';
  ok(/also while devices are in use/.test(said) && /join again by themselves/.test(said) && !/skips/.test(said), '"Check now": says that devices leave the Wi-Fi for a moment, and does not promise to wait');
  await sheet.getByRole('button', { name: 'Check now' }).click();
  ok(await seen(live.locator('text=Queued. The result appears below.'), 4000) && sent.length === 1 && sent[0].reason === 'check the Wi-Fi channel', 'sent once, with the reason');
}
