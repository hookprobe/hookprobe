// Post-build: move Astro's per-page inline scripts (the island runtime, ~4.9 KB, repeated in every page) into one
// shared, content-addressed file each, and reference it with <script src> at the same position.
//
// Why: Mission Control is embedded in the heqk kernel image, whose AP payload has a hard size limit (the HBoot load
// window, `ap-size-gate` in os/kernel/validate.sh). Twenty-odd copies of the same runtime cost ~50 KB gzipped.
// A classic (non-async, non-module) external script blocks and runs in document order exactly like the inline one,
// so behaviour is unchanged; only identical scripts that appear on at least two pages are moved. Scripts that stand side by
// side become one first: one file, one request, and the runtime never starts without the part before it.
//
// A file can get lost on the way, or the device can be busy for a moment. Without the runtime a page stays empty, and
// without the style sheet it has no look, until somebody reloads it. So each of them is asked for again (`again`), at most
// eight times for a page. The app's own modules need none of this: the runtime imports them a second time by itself.
import { readdirSync, readFileSync, writeFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { createHash } from 'node:crypto';

const dist = new URL('../dist/', import.meta.url).pathname;
const pages = [];
const walk = (d) => { for (const f of readdirSync(d)) { const p = join(d, f); if (statSync(p).isDirectory()) walk(p); else if (f.endsWith('.html')) pages.push(p); } };
walk(dist);

// Attribute-less inline scripts only (Astro's own output), any case, whitespace allowed before the closing '>'.
const INLINE = /<script\s*>([\s\S]*?)<\/script\s*>/gi;
const SIDE_BY_SIDE = /(<script\s*>(?:(?!<\/script)[\s\S])*)<\/script\s*><script\s*>/gi;
const read = (p) => readFileSync(p, 'utf8').replace(SIDE_BY_SIDE, '$1;\n');
const count = new Map();
for (const p of pages) for (const m of read(p).matchAll(INLINE)) count.set(m[1], (count.get(m[1]) ?? 0) + 1);

const files = new Map();
for (const [body, n] of count) {
  if (n < 2 || body.length < 100) continue;
  const name = `_astro/inline-${createHash('sha256').update(body).digest('hex').slice(0, 12)}.js`;
  writeFileSync(join(dist, name), body);
  files.set(body, name);
}

// The tag again, made from its own text, because a browser runs each script element once. Each "?" more makes it a new
// request, and heqk leaves it out when it looks for the file. Every byte here is in each page, and the image is nearly full.
const AGAIN = '<script>function again(e){(again.n=-~again.n)<9&&setTimeout(()=>e.replaceWith(document.createRange()'
  + '.createContextualFragment(e.outerHTML.replace(/\\.(js|css)/,"$&?"))),300*again.n)}</script>';
const STYLE = /<link rel="stylesheet" href="\/_astro\/[^"]+"(?=>)/g;

let saved = 0;
for (const p of pages) {
  const html = readFileSync(p, 'utf8');
  const out = read(p).replace(INLINE, (all, body) => (files.has(body) ? `<script src="/${files.get(body)}" onerror="again(this)"></script>` : all))
    .replace(STYLE, (tag) => `${tag} onerror="again(this)"`)
    .replace(/<(?:script|link)\b[^>]* onerror="again\(this\)"/, (first) => AGAIN + first);
  if (out !== html) { saved += html.length - out.length; writeFileSync(p, out); }
}
console.log(`shared-inline-scripts: ${files.size} script(s) shared across ${pages.length} pages, ${saved} bytes removed from HTML (${relative(process.cwd(), dist)})`);
