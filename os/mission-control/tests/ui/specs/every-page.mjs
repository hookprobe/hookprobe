// Every page, at a desk and on a phone: nothing is wider than the screen, no control that stays in place (the bars, the
// floating button) lies under another, and with forced colours (a Windows contrast theme) each mark and each selected
// item can still be seen. The pages come from the build, so a new page is checked without a new test.
import { readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const DIST = fileURLToPath(new URL('../../../dist/', import.meta.url));
const pages = (dir = '') => readdirSync(DIST + dir, { withFileTypes: true }).flatMap((e) =>
  e.isDirectory() ? pages(`${dir}${e.name}/`) : e.name === 'index.html' ? [`/${dir}`] : []);

function faults() {
  const shown = (e) => { const b = e.getBoundingClientRect(), s = getComputedStyle(e); return b.width > 0 && b.height > 0 && b.left >= 0 && b.right <= innerWidth && b.top >= 0 && b.bottom <= innerHeight && s.visibility === 'visible' && s.pointerEvents !== 'none' && !e.closest('[inert]'); };
  const stays = (e) => { for (let x = e; x; x = x.parentElement) if (getComputedStyle(x).position === 'fixed') return true; return false; };
  const covered = [...document.querySelectorAll('a[href], button, [role=tab]')].filter((e) => shown(e) && stays(e)).filter((e) => {
    const b = e.getBoundingClientRect(), top = document.elementFromPoint(b.x + b.width / 2, b.y + b.height / 2);
    return top && !e.contains(top) && !top.contains(e);
  }).map((e) => (e.getAttribute('aria-label') || e.textContent).trim().slice(0, 24));
  return { over: document.documentElement.scrollWidth - innerWidth, covered };
}

/** What only a background shows: marks with no text (a dot, a meter) and the selected items. Read before the colours are forced. */
function findMarks() {
  const seen = (e) => { const b = e.getBoundingClientRect(); return b.width > 0 && b.height > 0 && !e.closest('svg'); };
  const solid = (e) => { const c = getComputedStyle(e).backgroundColor.match(/[\d.]+/g).map(Number); return (c[3] ?? 1) > 0.05; };
  window.marks = [...document.querySelectorAll('body *')].filter((e) => seen(e) && !e.textContent.trim() && !e.matches('input, select, textarea') && !e.querySelector('svg, input') && solid(e));
}
function lostMarks() {
  const drawn = (e) => { const s = getComputedStyle(e); return s.forcedColorAdjust === 'none' || s.outlineStyle !== 'none' || s.borderTopStyle !== 'none'; };
  const picked = [...document.querySelectorAll('[aria-current=page], [aria-selected=true], [aria-pressed=true], [aria-checked=true]')];
  return [...new Set([...window.marks, ...picked].filter((e) => e.isConnected && !drawn(e)).map((e) => e.className || e.tagName))];
}

export default async function (t) {
  const all = pages();
  t.ok(all.length > 20, `the build has its pages (${all.length})`);
  for (const [w, h] of [[1440, 900], [390, 844]]) {
    const left = [...all], bad = [];
    await Promise.all(Array.from({ length: 4 }, async () => {
      const g = await t.page.context().newPage(); await g.setViewportSize({ width: w, height: h });
      for (let p = left.shift(); p; p = left.shift()) {
        await g.goto(t.base + p, { waitUntil: 'load' }); await g.waitForTimeout(700);
        const r = await g.evaluate(faults);
        if (r.over > 0) bad.push(`${p} is ${r.over} px too wide`);
        if (r.covered.length) bad.push(`${p}: covered ${r.covered.join(', ')}`);
        await g.evaluate(findMarks); await g.emulateMedia({ forcedColors: 'active' });
        const lost = await g.evaluate(lostMarks); await g.emulateMedia({ forcedColors: null });
        if (lost.length) bad.push(`${p}: lost with forced colours: ${lost.join(', ')}`);
      }
      await g.close();
    }));
    t.ok(bad.length === 0, `${all.length} pages at ${w} px: none too wide, no fixed control covered, every mark seen with forced colours${bad.length ? ` (${bad.join('; ')})` : ''}`);
  }
}
