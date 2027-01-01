// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Live leg of the card "Your answers" (Detect; ADR 0089 A6.3c), run by os/kernel/tools/mc-e2e.sh against heqk after that script
// has answered one detection and one incident. READ-ONLY: the card only reads, and its file is made in the browser.
// It proves what made-up answers cannot: that the kernel's three lists fit together as the card joins them. The expected numbers
// are counted here from the device's answers, not with the page's own code. In QEMU nothing is kept across a restart, so the
// older answers are there only on a device with storage (`t.notHere`).

export default async function yourAnswersLive(t) {
  const { page, ok, go, vis, seen } = t;
  const got = {};
  // only the card's own readings: the page reads shorter lists of the same two all the time
  page.on('response', (r) => { const u = new URL(r.url()); if (u.search === '?limit=500' || u.pathname === '/api/graph/answers') got[u.pathname] = r.ok() ? r.json().catch(() => null) : null; });
  const card = page.locator('[data-owner-answers]'), show = card.locator('button', { hasText: 'Show your answers' });

  t.at = 'your answers';
  await go('/detect/feed', 1500);
  await page.locator('[role=tab]', { hasText: 'Rules' }).click();
  if (!(await seen(show, 8000))) return t.notHere('your answers: the card (the device does not state graph_labels)');
  const before = '/api/graph/answers' in got;
  for (const p in got) delete got[p];
  await show.click();
  ok(await seen(card.locator('button', { hasText: 'Read again' }), 15000) && !before, 'your answers: the device answers, and only after the button is pressed');
  const [d, i, k] = [(await got['/api/detections'])?.detections, (await got['/api/incidents'])?.incidents, await got['/api/graph/answers']];
  const shaped = k && typeof k.kept === 'string' && Array.isArray(k.answers) && k.answers.every((a) => (a.about === 'detection' || a.about === 'incident')
    && ['right', 'wrong', 'unsure'].includes(a.verdict) && (a.id === null || (a.about === 'detection' && /^det:heqk:\d+$/.test(a.id)))
    && (a.rule === null) === (a.seen === null) && (a.rule === null || (Number.isInteger(a.rule) && a.rule < 1200000)) && typeof a.clock === 'boolean');
  ok(Array.isArray(d) && Array.isArray(i) && shaped, `your answers: the device's list has the shape that the card reads (${k?.answers?.length} kept, "${k?.kept}")`);
  if (!Array.isArray(d) || !Array.isArray(i) || !shaped) return;

  // what the card must say: every listed answer, and each kept one whose detection is not listed with its answer
  const answered = d.filter((x) => x.label), listed = new Set(answered.map((x) => x.id));
  const older = k.answers.filter((a) => a.about === 'detection' && !listed.has(a.id));
  const want = {};
  for (const [rule, verdict] of [...answered.map((x) => [x.rule_id, x.label.verdict]), ...older.filter((a) => a.rule !== null).map((a) => [1200000 + a.rule, a.verdict])]) {
    (want[rule] ??= { right: 0, wrong: 0, unsure: 0 })[verdict] += 1;
  }
  const line = (rule, v) => `${rule}|${v.right}|${v.wrong}|${v.unsure}`;
  const expected = Object.entries(want).map(([r, v]) => line(r, v)).sort().join(' ');
  const shown = (await card.locator('tbody tr').evaluateAll((l) => l.map((r) => [...r.cells].map((c) => c.textContent)))).map(([rule, ...n]) => [rule.match(/(\d+)$/)?.[1], ...n].join('|')).sort().join(' ');
  ok(shown === expected, `your answers: each answer counts once for its rule (${shown || 'none'}${shown === expected ? '' : `; the device says ${expected || 'none'}`})`);
  ok(await vis(card.locator(k.kept === 'until restart' ? 'text=Only what the device still lists is counted.' : 'text=your newest 64 answers')), 'your answers: says what is counted, as the device keeps it');

  const incidents = i.filter((x) => x.label);
  if (answered.length + incidents.length + k.answers.length === 0) return t.notHere('your answers: an answer, for the file');
  const [file] = await Promise.all([page.waitForEvent('download'), card.locator('button', { hasText: 'Save as a file' }).click()]);
  const chunks = []; for await (const c of await file.createReadStream()) chunks.push(c);
  const text = Buffer.concat(chunks).toString('utf8'), lines = text.trim().split(/\r?\n/).slice(1);
  const of = (about) => lines.filter((l) => l.startsWith(`${about},`) || l.startsWith(`"${about}",`)).length;
  // the kept answer about an incident names no incident, so how many of them are listed too is not known here: a lower and an upper end
  const keptInc = k.answers.filter((a) => a.about === 'incident').length;
  ok(of('detection') === answered.length + older.length && of('incident') >= Math.max(incidents.length, keptInc) && of('incident') <= incidents.length + keptInc,
    `your answers: the file has a line for each answer (${of('detection')} about detections, ${of('incident')} about incidents)`);
  const addresses = [...new Set([...d.flatMap((x) => [x.src_ip, x.dst_ip]), ...i.map((x) => x.device_ip)].filter(Boolean))];
  ok(!addresses.some((a) => text.includes(a)), `your answers: none of the device's ${addresses.length} addresses is in the file`);
  if (older.length) ok(true, `your answers: ${older.length} about detections that are no longer listed are counted`);
  else t.notHere('your answers: an answer whose detection is no longer listed');
}
