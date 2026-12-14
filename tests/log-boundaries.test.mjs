import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  withinImportLimits, MAX_IMPORT_LINES, MAX_RECORD_LENGTH, csvValue, isHostAddress,
} from '../lib/log-boundaries.ts';

test('file limits apply to physical records including the final fragment', () => {
  assert.ok(withinImportLimits('a'.repeat(MAX_RECORD_LENGTH)));
  assert.equal(withinImportLimits('a'.repeat(MAX_RECORD_LENGTH + 1)), false);
  assert.ok(withinImportLimits('a\n'.repeat(MAX_IMPORT_LINES)));
  assert.equal(withinImportLimits('a\n'.repeat(MAX_IMPORT_LINES) + 'b'), false);
});

test('CSV quotes remain escaped and formula-like text stays literal', () => {
  assert.equal(csvValue('a"b'), '"a""b"');
  assert.equal(csvValue(undefined), '""');
  for (const text of ['=1', ' +1', '\t-1', '@demo', '＝1']) {
    assert.equal(csvValue(text), '"' + "'" + text + '"');
  }
});

test('manual rule export accepts only unambiguous host addresses', () => {
  for (const ip of ['192.0.2.4', '2001:db8::1', '::ffff:192.0.2.1']) assert.ok(isHostAddress(ip));
  for (const ip of ['example.invalid', '192.0.2.1/24', '::1 extra', '192.0.2.256', '192.0.2.01', ':::']) {
    assert.equal(isHostAddress(ip), false);
  }
});
