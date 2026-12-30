import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  createMockEnv,
  findBash,
  linesOf,
  repoRoot,
  toBashPath,
  updateScript,
  runValidator,
} from './helpers.mjs';
import { validateDir } from '../scripts/validate_lists.mjs';

const URL = {
  cloudflare4: 'https://www.cloudflare.com/ips-v4',
  cloudflare6: 'https://www.cloudflare.com/ips-v6',
  tor: 'https://check.torproject.org/exit-addresses',
  datacenter: 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt',
  vpn: 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt',
  bunny4: 'https://bunnycdn.com/api/system/edgeserverlist/plain',
  bunny6: 'https://bunnycdn.com/api/system/edgeserverlist/ipv6/plain',
  stripe: 'https://stripe.com/files/ips/ips_webhooks.txt',
  goodBotsBase: 'https://raw.githubusercontent.com/AnTheMaker/GoodBots/refs/heads/main/iplists/',
  firehol1: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset',
  threatfox: 'https://raw.githubusercontent.com/elliotwutingfeng/ThreatFox-IOC-IPs/main/ips.txt',
  stopforumspam: 'https://www.stopforumspam.com/downloads/toxic_ip_cidr.txt',
  abuseipdb: 'https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/refs/heads/main/abuseipdb-s100-30d.ipv4',
  binarydefense: 'https://binarydefense.com/banlist.txt',
  botscout: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/botscout_7d.ipset',
  proxies: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_proxies.netset',
  netmountains: 'https://raw.githubusercontent.com/NETMOUNTAINS/Curated-IP-Blocklist/main/ip-blacklist.list',
  countryBase: 'https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country',
};

const goodBotBodies = {
  googlebot: '# comment\n66.249.66.1\n66.249.66.1\nnot-an-ip\n2001:4860:4801:10::/64\n\n',
  duckduckbot: '20.191.45.0/24\n',
  facebookbot: '2a03:2880::/32\n',
  bingbot: '40.77.167.1\r\n',
  telegrambot: '149.154.160.0/20\n',
  twitterbot: '199.59.148.0/22\n',
  yandex: '5.255.253.0/24\n',
  applebot: '17.0.0.0/8\n',
};

const goodBotUrls = Object.keys(goodBotBodies).map(name => `${URL.goodBotsBase}${name}.ips`);
const countryUrl = (cc, family) => `${URL.countryBase}/${cc}/${family}-aggregated.txt`;

function coreFixtures() {
  const fixtures = {
    [URL.cloudflare4]: '173.245.48.0/20\n',
    [URL.cloudflare6]: '2400:cb00::/32\n',
    [URL.tor]: 'ExitNode ABC\nPublished 2026-01-01\nExitAddress 2.2.2.2 2026-01-01\nExitAddress 1.1.1.1 2026-01-01\nExitAddress 2.2.2.2 2026-01-02\n',
    [URL.datacenter]: '1.2.0.0/16\n3.3.3.3\n',
    [URL.vpn]: '5.5.5.0/24\n5.5.5.1\n',
    [URL.bunny4]: '89.187.188.227\n',
    [URL.bunny6]: '2a02:6ea0::/32\n',
    [URL.stripe]: '54.187.174.169\n',
    [URL.firehol1]: '# firehol header\n#\n0.0.0.0/8\n1.10.16.0/20\n1.1.220.166\nthis is not an ip\n',
    [URL.threatfox]: '1.4.195.114\n1.1.220.166\n',
    [URL.stopforumspam]: '103.81.182.0/24\n',
    [URL.abuseipdb]: '#\n# Last updated: 2026-01-01\n1.0.164.165      # TH  AS23969   TOT\n1.12.46.247\t# CN  AS45090\r\n',
    [URL.binarydefense]: '#\n# banlist\n5.5.5.5\n',
    [URL.botscout]: '# botscout\n5.5.5.5\n6.6.6.6\n',
    [URL.proxies]: '# proxy header\n#\n1.0.19.98\n1.0.19.98\n1.0.19.240\r\nnot-an-ip\n2001:db8::/32\n',
    [URL.netmountains]: '1.10.16.0/20\n1.10.16.0/20\n100.64.0.0/10\n198.18.0.0/15\n',
  };
  for (const [name, body] of Object.entries(goodBotBodies)) {
    fixtures[`${URL.goodBotsBase}${name}.ips`] = body;
  }
  return fixtures;
}

function addCoreResponses(env, overrides = {}) {
  const fixtures = { ...coreFixtures(), ...overrides };
  for (const [url, value] of Object.entries(fixtures)) {
    if (typeof value === 'string') env.addResponse(url, { status: 200, body: value });
    else env.addResponse(url, { status: value.status ?? 200, body: value.body ?? '' });
  }
  return Object.keys(fixtures);
}

function expectedFile(lines) {
  return [...lines].sort().join('\n') + '\n';
}

test('update_lists.sh builds every core, bot, threat, proxy and optional list', () => {
  const env = createMockEnv();
  try {
    const expectedUrls = addCoreResponses(env);
    const result = env.run();
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');

    assert.equal(env.read('cloudflare_ips.lst'), '173.245.48.0/20\n\n2400:cb00::/32\n');
    assert.equal(env.read('tor_ips.lst'), '1.1.1.1\n2.2.2.2\n');
    assert.equal(env.read('datacenter_ips.lst'), '1.2.0.0/16\n3.3.3.3\n');
    assert.equal(env.read('vpn_ips.lst'), '5.5.5.0/24\n5.5.5.1\n');
    assert.equal(env.read('bunnynet_ips.lst'), '89.187.188.227\n\n2a02:6ea0::/32\n');
    assert.equal(env.read('stripe_webhook_ips.lst'), '54.187.174.169\n');

    assert.equal(
      env.read('good_bots.lst'),
      expectedFile([
        '66.249.66.1',
        '2001:4860:4801:10::/64',
        '20.191.45.0/24',
        '2a03:2880::/32',
        '40.77.167.1',
        '149.154.160.0/20',
        '199.59.148.0/22',
        '5.255.253.0/24',
        '17.0.0.0/8',
      ]),
    );

    assert.equal(
      env.read('threats.lst'),
      expectedFile([
        '0.0.0.0/8',
        '1.10.16.0/20',
        '1.1.220.166',
        '1.4.195.114',
        '103.81.182.0/24',
        '1.0.164.165',
        '1.12.46.247',
        '5.5.5.5',
        '6.6.6.6',
      ]),
    );

    assert.equal(
      env.read('proxy_ips.lst'),
      expectedFile(['1.0.19.98', '1.0.19.240', '2001:db8::/32']),
    );
    assert.equal(
      env.read('netmountains_ips.lst'),
      expectedFile(['1.10.16.0/20', '100.64.0.0/10', '198.18.0.0/15']),
    );

    assert.equal(env.read('country_blocklist.lst'), '');
    assert.deepEqual(
      fs.readdirSync(env.outDir).filter(name => /^country_[a-z]{2}\.lst$/.test(name)),
      [],
    );

    assert.deepEqual([...result.calls].sort(), [...expectedUrls].sort());
    assert.equal(new Set(result.calls).size, result.calls.length);

    const validation = validateDir(env.outDir);
    assert.deepEqual(validation.errors, []);
    assert.equal(validation.files, 11);
  } finally {
    env.cleanup();
  }
});

test('country blacklist handles uppercase, comments, CRLF/BOM, missing IPv6 and removes stale files', () => {
  const env = createMockEnv();
  try {
    addCoreResponses(env);
    env.addResponse(countryUrl('fi', 'ipv4'), {
      body: '# Country: Finland (FI)\n#\n2.58.88.0/22\nnot-an-ip\n',
    });
    env.addResponse(countryUrl('fi', 'ipv6'), {
      body: '# Address family: IPv6\n2001:670::/29\n',
    });
    env.addResponse(countryUrl('ru', 'ipv4'), {
      body: '# Country: Russia (RU)\n5.16.0.0/16\n',
    });
    env.addResponse(countryUrl('ru', 'ipv6'), { status: 404 });

    fs.mkdirSync(env.outDir, { recursive: true });
    fs.writeFileSync(path.join(env.outDir, 'country_de.lst'), '9.9.9.9\n');
    fs.writeFileSync(path.join(env.outDir, 'country_zz.lst'), '8.8.8.8\n');
    fs.writeFileSync(path.join(env.outDir, 'country_blocklist.lst'), '9.9.9.9\n');
    env.writeCountries('\ufeff# heading\r\nfi\r\n\r\nRU # russia\r\n');

    const result = env.run();
    assert.equal(result.status, 0, result.stderr);
    assert.equal(env.exists('country_de.lst'), false);
    assert.equal(env.exists('country_zz.lst'), false);
    assert.equal(env.read('country_fi.lst'), expectedFile(['2.58.88.0/22', '2001:670::/29']));
    assert.equal(env.read('country_ru.lst'), expectedFile(['5.16.0.0/16']));
    assert.equal(
      env.read('country_blocklist.lst'),
      expectedFile(['2.58.88.0/22', '2001:670::/29', '5.16.0.0/16']),
    );

    assert.deepEqual(
      result.calls.filter(url => url.includes('/country/')).sort(),
      [
        countryUrl('fi', 'ipv4'),
        countryUrl('fi', 'ipv6'),
        countryUrl('ru', 'ipv4'),
        countryUrl('ru', 'ipv6'),
      ].sort(),
    );
    assert.deepEqual(validateDir(env.outDir).errors, []);
  } finally {
    env.cleanup();
  }
});

test('empty or comment-only country config produces an empty combined list and removes stale files', () => {
  const env = createMockEnv();
  try {
    addCoreResponses(env);
    fs.mkdirSync(env.outDir, { recursive: true });
    fs.writeFileSync(path.join(env.outDir, 'country_fi.lst'), '2.58.88.0/22\n');
    fs.writeFileSync(path.join(env.outDir, 'country_blocklist.lst'), '2.58.88.0/22\n');
    env.writeCountries('# nothing selected\n\n');

    const result = env.run();
    assert.equal(result.status, 0, result.stderr);
    assert.equal(env.exists('country_fi.lst'), false);
    assert.equal(env.read('country_blocklist.lst'), '');
    assert.deepEqual(result.calls.filter(url => url.includes('/country/')), []);
    assert.deepEqual(validateDir(env.outDir).errors, []);
  } finally {
    env.cleanup();
  }
});

test('invalid country code fails the run', () => {
  const env = createMockEnv();
  try {
    addCoreResponses(env);
    env.writeCountries('finland\n');

    const result = env.run();
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Invalid country code in blocked_countries\.txt: 'finland'/);
    assert.equal(env.exists('country_finland.lst'), false);
  } finally {
    env.cleanup();
  }
});

test('missing country list download fails the run without leaving a country file', () => {
  const env = createMockEnv();
  try {
    addCoreResponses(env);
    env.addResponse(countryUrl('zz', 'ipv4'), { status: 404 });
    env.writeCountries('zz\n');

    const result = env.run();
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /HTTP 404/);
    assert.equal(env.exists('country_zz.lst'), false);
    assert.equal(env.read('country_blocklist.lst'), '');
  } finally {
    env.cleanup();
  }
});

test('upstream source failure aborts the update', () => {
  const env = createMockEnv();
  try {
    addCoreResponses(env, { [URL.binarydefense]: { status: 500 } });

    const result = env.run();
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /HTTP 500/);
    assert.equal(env.exists('threats.lst'), false);
    assert.equal(env.exists('proxy_ips.lst'), false);
  } finally {
    env.cleanup();
  }
});

test('update script and mock fixture syntax are valid', () => {
  const bash = findBash();
  for (const file of [updateScript, path.join(repoRoot, 'tests', 'mock_curl.sh')]) {
    const result = spawnSync(bash, ['-n', toBashPath(file)], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
  }
});

test('workflows run the tests, updater and validator', () => {
  const updateWorkflow = fs.readFileSync(
    path.join(repoRoot, '.github', 'workflows', 'update_ip_list.yml'),
    'utf8',
  );
  assert.match(updateWorkflow, /node --test "tests\/\*\.test\.mjs"/);
  assert.match(updateWorkflow, /bash scripts\/update_lists\.sh/);
  assert.match(updateWorkflow, /node scripts\/validate_lists\.mjs ip_list/);

  const testWorkflow = fs.readFileSync(
    path.join(repoRoot, '.github', 'workflows', 'tests.yml'),
    'utf8',
  );
  assert.match(testWorkflow, /node --test "tests\/\*\.test\.mjs"/);
});

test('validator CLI accepts a valid directory and rejects an invalid one', () => {
  const env = createMockEnv();
  try {
    fs.mkdirSync(env.outDir, { recursive: true });
    fs.writeFileSync(path.join(env.outDir, 'sample.lst'), '1.2.3.4\n2001:db8::/32\n');
    fs.writeFileSync(path.join(env.outDir, 'country_blocklist.lst'), '');

    const ok = runValidator(env.outDir);
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /Validated 2 files, 2 entries/);

    fs.writeFileSync(path.join(env.outDir, 'bad.lst'), '256.1.1.1\n');
    const bad = runValidator(env.outDir);
    assert.notEqual(bad.status, 0);
    assert.match(bad.stderr, /bad\.lst:1: invalid entry "256\.1\.1\.1"/);
  } finally {
    env.cleanup();
  }
});
