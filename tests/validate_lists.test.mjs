import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { validateDir, validateFile } from '../scripts/validate_lists.mjs';
import { repoRoot } from './helpers.mjs';

function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iplist-validate-'));
  test.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('accepts IPv4/IPv6 addresses and CIDRs with blank lines', () => {
  const dir = tempDir();
  fs.writeFileSync(
    path.join(dir, 'sample.lst'),
    '1.2.3.4\n10.0.0.0/8\n2001:db8::1\n2001:db8::/32\n\n',
  );
  const result = validateDir(dir);
  assert.deepEqual(result.errors, []);
  assert.equal(result.entries, 4);
});

test('allows empty country lists but rejects other empty lists', () => {
  const dir = tempDir();
  fs.writeFileSync(path.join(dir, 'country_blocklist.lst'), '');
  fs.writeFileSync(path.join(dir, 'country_fi.lst'), '');
  assert.deepEqual(validateDir(dir).errors, []);

  fs.writeFileSync(path.join(dir, 'threats.lst'), '');
  const result = validateDir(dir);
  assert.equal(result.errors.length, 1);
  assert.match(result.errors[0], /threats\.lst: list is empty/);
});

test('rejects malformed entries', () => {
  const dir = tempDir();
  const invalid = [
    '256.1.1.1',
    '1.2.3.4/33',
    '2001:db8::/129',
    'not-an-ip',
    '1.2.3.4 # comment',
    ' 1.2.3.4',
    '1.2.3.4/24/1',
    '1.2.3',
    '2001:db8:::1',
    '01.2.3.4',
  ];
  for (const [i, entry] of invalid.entries()) {
    const file = path.join(dir, `bad_${i}.lst`);
    fs.writeFileSync(file, `1.2.3.4\n${entry}\n`);
    const { errors } = validateFile(file);
    assert.equal(errors.length, 1, entry);
    assert.match(errors[0], new RegExp(`:2: invalid entry`));
  }
});

test('reports when a directory contains no lists', () => {
  const dir = tempDir();
  const result = validateDir(dir);
  assert.equal(result.files, 0);
  assert.equal(result.errors.length, 1);
  assert.match(result.errors[0], /no \.lst files found/);
});

test('all tracked ip_list files are valid', () => {
  const result = validateDir(path.join(repoRoot, 'ip_list'));
  assert.deepEqual(result.errors, []);
  assert.ok(result.files >= 8);
  assert.ok(result.entries > 0);
});
