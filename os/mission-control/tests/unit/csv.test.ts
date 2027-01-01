// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { csvCell, csvFile } from '../../src/store/csv.ts';

test('a cell that a spreadsheet would run is plain text, and quotes, commas and new lines stay in their cell', () => {
  for (const v of ['=1+1', '+1', '-1', '@a', '\ta']) assert.equal(csvCell(v), `'${v}`);
  assert.equal(csvCell('a, "b"'), '"a, ""b"""');
  assert.equal(csvCell('=a,b'), `"'=a,b"`);
  assert.equal(csvCell('a\nb'), '"a\nb"');
  assert.equal(csvCell('Ștefan'), 'Ștefan');
});

test('a file: one UTF-8 mark at the start, the titles, each row on its line, every cell made safe', () => {
  assert.equal(csvFile(['name', 'time (UTC)'], [['=x', ''], ['a,b', 'ü']]), `\ufeffname,time (UTC)\n'=x,\n"a,b",ü\n`);
  assert.equal(csvFile(['name'], []), '\ufeffname\n');
});
