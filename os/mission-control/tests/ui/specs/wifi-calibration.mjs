// ADR 0073 / gap G56: the "Channel calibration" card reports only what the device's /api/wifi/calibration says. In
// preview (no device answers) it must not appear at all — no invented schedule, history or "Check now" button.
export default async function (t) {
  const { page, ok, go } = t;
  await go('/network/wifi', 1500);
  const card = await page.locator('[aria-label="Channel calibration"]').count();
  ok(card === 0, 'Wi-Fi calibration: no card in preview (nothing invented without a device)');
  const text = await page.locator('main').innerText();
  ok(!/Check now|No check has run|Weekly, Sunday/.test(text), 'Wi-Fi calibration: no sample schedule or history text in preview');
  ok(/Wi-Fi/.test(text), 'Wi-Fi settings still render around it');
}
