import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const repoRoot = path.resolve(fileURLToPath(new URL('..', import.meta.url)));
export const updateScript = path.join(repoRoot, 'scripts', 'update_lists.sh');
export const validateScript = path.join(repoRoot, 'scripts', 'validate_lists.mjs');

export function findBash() {
  if (process.env.BASH) return process.env.BASH;
  if (process.platform === 'win32') {
    const candidates = [
      'C:/Program Files/Git/bin/bash.exe',
      'C:/Program Files/Git/usr/bin/bash.exe',
      'C:/Program Files (x86)/Git/bin/bash.exe',
    ];
    for (const candidate of candidates) {
      if (fs.existsSync(candidate)) return candidate;
    }
  }
  return 'bash';
}

export function toBashPath(p) {
  if (process.platform !== 'win32') return p;
  const abs = path.resolve(p).replace(/\\/g, '/');
  return abs.replace(/^([A-Za-z]):/, (_, drive) => `/${drive.toLowerCase()}`);
}

export function createMockEnv() {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'iplist-test-'));
  const fixturesDir = path.join(tmpRoot, 'fixtures');
  const workDir = path.join(tmpRoot, 'work');
  const outDir = path.join(workDir, 'ip_list');
  fs.mkdirSync(fixturesDir, { recursive: true });
  fs.mkdirSync(workDir, { recursive: true });

  const mockCurl = path.join(tmpRoot, 'mock-curl');
  fs.copyFileSync(fileURLToPath(new URL('./mock_curl.sh', import.meta.url)), mockCurl);
  fs.chmodSync(mockCurl, 0o755);

  const responsesFile = path.join(tmpRoot, 'responses.tsv');
  const callLog = path.join(tmpRoot, 'calls.log');
  const responses = new Map();
  let fixtureCount = 0;

  function writeCallLogEmpty() {
    fs.writeFileSync(callLog, '');
  }
  writeCallLogEmpty();

  const env = {
    tmpRoot,
    workDir,
    outDir,
    addResponse(url, { status = 200, body = '' } = {}) {
      const fixture = `fixture_${++fixtureCount}.txt`;
      fs.writeFileSync(path.join(fixturesDir, fixture), body);
      responses.set(url, { status, fixture });
    },
    writeCountries(content) {
      fs.writeFileSync(path.join(workDir, 'blocked_countries.txt'), content);
    },
    writeResponses() {
      const lines = [...responses].map(([url, { status, fixture }]) => `${url}\t${status}\t${fixture}`);
      fs.writeFileSync(responsesFile, lines.join('\n') + (lines.length ? '\n' : ''));
    },
    calls() {
      const text = fs.readFileSync(callLog, 'utf8');
      return text ? text.trimEnd().split(/\r?\n/) : [];
    },
    run(extraEnv = {}) {
      this.writeResponses();
      writeCallLogEmpty();
      const result = spawnSync(findBash(), [toBashPath(updateScript)], {
        cwd: workDir,
        env: {
          ...process.env,
          CURL_BIN: toBashPath(mockCurl),
          MOCK_RESPONSES: toBashPath(responsesFile),
          MOCK_FIXTURES_DIR: toBashPath(fixturesDir),
          MOCK_CALL_LOG: toBashPath(callLog),
          IP_LIST_DIR: 'ip_list',
          BLOCKED_COUNTRIES_FILE: 'blocked_countries.txt',
          ...extraEnv,
        },
        encoding: 'utf8',
      });
      return { ...result, calls: this.calls() };
    },
    read(name) {
      return fs.readFileSync(path.join(outDir, name), 'utf8');
    },
    exists(name) {
      return fs.existsSync(path.join(outDir, name));
    },
    cleanup() {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    },
  };
  return env;
}

export function linesOf(text) {
  return text.split(/\r?\n/).filter(line => line !== '');
}

export function runValidator(dir) {
  return spawnSync(process.execPath, [validateScript, dir], { encoding: 'utf8' });
}
