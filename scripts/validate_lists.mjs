#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';

function parseEntry(entry) {
  const parts = entry.split('/');
  if (parts.length > 2) return false;
  const [addr, prefix] = parts;
  if (net.isIPv4(addr)) {
    if (prefix === undefined) return true;
    if (!/^\d{1,2}$/.test(prefix)) return false;
    const n = Number(prefix);
    return n >= 0 && n <= 32;
  }
  if (net.isIPv6(addr)) {
    if (prefix === undefined) return true;
    if (!/^\d{1,3}$/.test(prefix)) return false;
    const n = Number(prefix);
    return n >= 0 && n <= 128;
  }
  return false;
}

export function validateFile(file) {
  const name = path.basename(file);
  const allowEmpty = /^country_[a-z]{2}\.lst$/.test(name) || name === 'country_blocklist.lst';
  const text = fs.readFileSync(file, 'utf8');
  const lines = text.split(/\r?\n/);
  const errors = [];
  let entries = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line === '') continue;
    entries++;
    if (/\s/.test(line) || !parseEntry(line)) {
      errors.push(`${file}:${i + 1}: invalid entry ${JSON.stringify(line.slice(0, 120))}`);
      if (errors.length >= 20) break;
    }
  }
  if (entries === 0 && !allowEmpty) errors.push(`${file}: list is empty`);
  return { entries, errors };
}

export function validateDir(dir) {
  const files = fs.readdirSync(dir).filter(f => f.endsWith('.lst')).sort();
  const allErrors = [];
  let total = 0;
  if (files.length === 0) allErrors.push(`${dir}: no .lst files found`);
  for (const f of files) {
    const { entries, errors } = validateFile(path.join(dir, f));
    total += entries;
    allErrors.push(...errors);
  }
  return { files: files.length, entries: total, errors: allErrors };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const dir = process.argv[2] || 'ip_list';
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
    console.error(`Not a directory: ${dir}`);
    process.exit(1);
  }
  const result = validateDir(dir);
  if (result.errors.length) {
    for (const e of result.errors) console.error(e);
    process.exit(1);
  }
  console.log(`Validated ${result.files} files, ${result.entries} entries`);
}
