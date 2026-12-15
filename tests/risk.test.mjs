// Kontrakt reguł ryzyka (lib/risk.ts): progi, uzasadnienia, wagi z
// "message repeated", zaufane IP i konta, sukces po serii porażek.
// Dane są syntetyczne, adresy dokumentacyjne (RFC 5737 / RFC 3849).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { parseAuthLog } from '../lib/auth-log.ts';
import { DEFAULT_POLICY, makeIpSummaries } from '../lib/risk.ts';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
let second = 0;
const line = (message) => {
  second += 1;
  const s = String(second % 60).padStart(2, '0');
  return `Dec  9 11:${String(Math.floor(second / 60) % 60).padStart(2, '0')}:${s} guard-test sshd[9]: ${message}`;
};
const fail = (user, ip, n = 1) => Array.from({ length: n }, () => line(`Failed password for ${user} from ${ip} port 40000 ssh2`));
const summarize = (lines, policy = DEFAULT_POLICY) =>
  Object.fromEntries(makeIpSummaries(parseAuthLog(lines.join('\n')), policy).map((s) => [s.ip, s]));
const rules = (summary) => summary.reasons.map((reason) => reason.rule);

test('failure thresholds: 2 → none, 3 → low, 5 → medium, 10 → high (default policy)', () => {
  const ip = '192.0.2.10';
  const expectations = [
    [2, 'Niskie', 0, []],
    [3, 'Niskie', 1, ['failures_low']],
    [4, 'Niskie', 1, ['failures_low']],
    [5, 'Średnie', 3, ['failures_medium']],
    [9, 'Średnie', 3, ['failures_medium']],
    [10, 'Wysokie', 5, ['failures_high']],
  ];
  for (const [n, risk, score, expectedRules] of expectations) {
    const summary = summarize(fail('ops', ip, n))[ip];
    assert.equal(summary.failed, n);
    assert.equal(summary.risk, risk, n + ' failures');
    assert.equal(summary.score, score, n + ' failures');
    assert.deepEqual(rules(summary), expectedRules, n + ' failures');
  }
});

test('every point of the score has a human-readable reason', () => {
  const ip = '198.51.100.23';
  const summary = summarize([...fail('root', ip, 9), ...fail('admin', ip), ...fail('deploy', ip)])[ip];
  assert.deepEqual(rules(summary), ['failures_high', 'root_attempts', 'broad_targeting']);
  assert.equal(summary.score, summary.reasons.reduce((sum, r) => sum + r.points, 0));
  assert.equal(summary.risk, 'Wysokie');
  for (const reason of summary.reasons) assert.match(reason.text, /\S{3,}/);
  assert.match(summary.reasons[0].text, /11 nieudanych logowań/);
});

test('"message repeated" weight counts toward thresholds', () => {
  const ip = '198.51.100.23';
  const summary = summarize([
    ...fail('root', ip),
    line(`message repeated 9 times: [ Failed password for root from ${ip} port 40000 ssh2]`),
  ])[ip];
  assert.equal(summary.failed, 10);
  assert.equal(summary.rootAttempts, 10);
  assert.equal(summary.risk, 'Wysokie');
});

test('root counts only failed logins, not closes or limits of the same attempt', () => {
  const ip = '203.0.113.72';
  const summary = summarize([
    line(`Connection closed by authenticating user root ${ip} port 55001 [preauth]`),
    line(`Disconnected from authenticating user root ${ip} port 55002 [preauth]`),
    line(`error: maximum authentication attempts exceeded for root from ${ip} port 55003 ssh2 [preauth]`),
  ])[ip];
  assert.equal(summary.rootAttempts, 0);
  assert.deepEqual(rules(summary), ['auth_limit']);
  assert.equal(summary.risk, 'Niskie');
});

test('invalid accounts are counted as distinct names, not log lines', () => {
  const ip = '192.0.2.44';
  const attempt = (user) => [
    line(`Invalid user ${user} from ${ip} port 1`),
    line(`Failed password for invalid user ${user} from ${ip} port 1 ssh2`),
    line(`Connection closed by invalid user ${user} ${ip} port 1 [preauth]`),
  ];
  const one = summarize(attempt('oracle'))[ip];
  assert.equal(one.invalidUsers, 1);
  assert.deepEqual(rules(one), []); // 1 porażka, 1 konto: brak sygnału
  const two = summarize([...attempt('oracle'), ...attempt('postgres')])[ip];
  assert.equal(two.invalidUsers, 2);
  assert.deepEqual(rules(two), ['invalid_accounts_some']);
  assert.equal(two.risk, 'Średnie');
  const four = summarize(['a', 'b', 'c', 'd'].flatMap(attempt))[ip];
  assert.equal(four.invalidUsers, 4);
  assert.deepEqual(rules(four), ['failures_low', 'invalid_accounts_many']);
});

test('successful login after a series of failures is flagged; success first is not', () => {
  const ip = '203.0.113.50';
  const accepted = line(`Accepted password for deploy from ${ip} port 51008 ssh2`);
  const after = summarize([...fail('deploy', ip, 5), accepted])[ip];
  assert.equal(after.successAfterFailures, true);
  assert.deepEqual(rules(after), ['failures_medium', 'success_after_failures']);
  assert.equal(after.risk, 'Wysokie');
  const before = summarize([accepted, ...fail('deploy', ip, 5)])[ip];
  assert.equal(before.successAfterFailures, false);
  assert.equal(before.risk, 'Średnie');
  const fewFailures = summarize([...fail('deploy', ip, 4), accepted])[ip];
  assert.equal(fewFailures.successAfterFailures, false);
});

test('probes: 3 handshakes without SSH are a weak scan signal', () => {
  const ip = '198.51.100.90';
  const probe = () => line(`Did not receive identification string from ${ip} port 60001`);
  assert.deepEqual(rules(summarize([probe(), probe()])[ip]), []);
  const three = summarize([probe(), probe(), probe()])[ip];
  assert.deepEqual(rules(three), ['probes']);
  assert.equal(three.risk, 'Niskie');
});

test('trusted IP skips all rules and says so', () => {
  const ip = '192.0.2.200';
  const summary = summarize(fail('root', ip, 20), { ...DEFAULT_POLICY, trustedIps: [' 192.0.2.200 '] })[ip];
  assert.equal(summary.score, 0);
  assert.equal(summary.risk, 'Niskie');
  assert.deepEqual(rules(summary), ['trusted_ip']);
});

test('trusted user failures are excluded from scoring and reported; invalid users never are', () => {
  const ip = '192.0.2.201';
  const policy = { ...DEFAULT_POLICY, trustedUsers: ['ops'] };
  const summary = summarize([...fail('ops', ip, 12), ...fail('root', ip, 2)], policy)[ip];
  assert.equal(summary.failed, 2);
  assert.equal(summary.ignoredTrustedFailures, 12);
  assert.deepEqual(rules(summary), ['trusted_users_ignored']);
  assert.equal(summary.risk, 'Niskie');
  // nieistniejące konto o tej samej nazwie nie jest zaufane
  const invalid = summarize(
    Array.from({ length: 10 }, () => line(`Failed password for invalid user ops from ${ip} port 1 ssh2`)),
    policy,
  )[ip];
  assert.equal(invalid.failed, 10);
  assert.equal(invalid.risk, 'Wysokie');
});

test('custom thresholds from the policy panel are respected', () => {
  const ip = '192.0.2.11';
  const policy = { ...DEFAULT_POLICY, highFailureThreshold: 4, mediumFailureThreshold: 2, rootAttemptThreshold: 1 };
  assert.deepEqual(rules(summarize(fail('root', ip, 4), policy)[ip]), ['failures_high', 'root_attempts']);
  assert.deepEqual(rules(summarize(fail('ops', ip, 1), policy)[ip]), ['failures_low']);
});

test('events without an address are ignored; empty input gives no summaries', () => {
  assert.deepEqual(makeIpSummaries([]), []);
  assert.deepEqual(makeIpSummaries(parseAuthLog('garbage\n\n')), []);
});

test('variants fixture: expected risk per address (documented in README)', async () => {
  const text = await readFile(path.join(root, 'fixtures/ssh-auth-variants.log'), 'utf8');
  const result = makeIpSummaries(parseAuthLog(text)).map((s) => [s.ip, s.risk, s.score, rules(s)]);
  assert.deepEqual(result, [
    ['198.51.100.23', 'Wysokie', 6, ['failures_medium', 'root_attempts', 'auth_limit']],
    ['203.0.113.50', 'Wysokie', 6, ['failures_medium', 'success_after_failures']],
    ['192.0.2.44', 'Średnie', 4, ['failures_low', 'invalid_accounts_many']],
    ['198.51.100.90', 'Niskie', 1, ['probes']],
    ['2001:db8::20', 'Niskie', 0, []],
    ['203.0.113.99', 'Niskie', 0, []],
  ]);
});
