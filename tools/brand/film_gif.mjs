// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Pictures to a GIF: node film_gif.mjs JOB.json. The library sharp comes with Mission Control's own packages; nothing is fetched.
import { readFileSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
const job = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const sharp = createRequire(job.packages)('sharp');
const frames = await Promise.all(job.files.map((f) => sharp(f).resize({ width: job.width }).png().toBuffer()));
await sharp(frames, { join: { animated: true } }).gif({ delay: job.delays, loop: 0, effort: 8, colours: job.colours ?? 128, dither: 0, interFrameMaxError: 2 }).toFile(job.out);
console.log('GIF', job.files.length, statSync(job.out).size);
