// Kontrakt parsera dla reprezentatywnych, zanonimizowanych formatów sshd:
// OpenSSH 9.8+ (sshd-session), rsyslog "message repeated", MaxAuthTries,
// rozłączenia, ślady skanerów oraz wpisy błędne i graniczne.
// Wszystkie adresy są dokumentacyjne (RFC 5737 / RFC 3849).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { eventCount, MAX_REPEAT_COUNT, parseAuthLog, parseMessage } from '../lib/auth-log.ts';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const one = (line) => {
  const events = parseAuthLog(line);
  assert.equal(events.length, 1);
  return events[0];
};
const msg = (message, proc = 'sshd[42]') => one(`Dec  9 10:00:00 guard-test ${proc}: ${message}`);
const pick = (event) => ({
  type: event.eventType,
  user: event.username,
  ip: event.sourceIp,
  port: event.sourcePort,
  method: event.authMethod,
  invalid: event.invalidUser,
  preauth: event.preauth,
  count: event.count,
  rule: event.rule,
});

test('sshd, sshd-session and sshd-auth process names give the same event', () => {
  for (const proc of ['sshd[42]', 'sshd-session[42]', 'sshd-auth[42]', 'sshd']) {
    const event = msg('Failed password for root from 192.0.2.1 port 40000 ssh2', proc);
    assert.equal(event.eventType, 'failed', proc);
    assert.equal(event.username, 'root', proc);
  }
  // inne programy z "sshd" w nazwie nie są brane za sshd
  assert.equal(msg('Failed password for root from 192.0.2.1 port 40000 ssh2', 'sshd-keygen[42]').eventType, 'unknown');
});

test('recognized message variants (valid entries)', () => {
  const cases = [
    ['Accepted publickey for ops from 2001:db8::20 port 53301 ssh2: ED25519 SHA256:Abc',
      { type: 'accepted', user: 'ops', ip: '2001:db8::20', port: '53301', method: 'publickey', rule: 'accepted' }],
    ['Accepted keyboard-interactive/pam for ops from 192.0.2.5 port 1 ssh2',
      { type: 'accepted', user: 'ops', ip: '192.0.2.5', port: '1', method: 'keyboard-interactive/pam', rule: 'accepted' }],
    ['Failed none for invalid user scan from 192.0.2.6 port 2 ssh2',
      { type: 'failed', user: 'scan', ip: '192.0.2.6', port: '2', method: 'none', invalid: true, rule: 'failed' }],
    ['Invalid user oracle from 198.51.100.78 port 57492',
      { type: 'invalid_user', user: 'oracle', ip: '198.51.100.78', port: '57492', invalid: true, rule: 'invalid_user' }],
    ['error: maximum authentication attempts exceeded for root from 198.51.100.23 port 42100 ssh2 [preauth]',
      { type: 'auth_limit', user: 'root', ip: '198.51.100.23', port: '42100', invalid: false, preauth: true, rule: 'auth_limit' }],
    ['Disconnecting authenticating user root 198.51.100.23 port 42100: Too many authentication failures [preauth]',
      { type: 'connection_closed', user: 'root', ip: '198.51.100.23', port: '42100', preauth: true, rule: 'connection_closed' }],
    ['Disconnected from invalid user guest 192.0.2.44 port 50106 [preauth]',
      { type: 'connection_closed', user: 'guest', ip: '192.0.2.44', port: '50106', invalid: true, preauth: true, rule: 'connection_closed' }],
    ['Disconnected from user ops 2001:db8::20 port 53301',
      { type: 'connection_closed', user: 'ops', ip: '2001:db8::20', port: '53301', preauth: false, rule: 'connection_closed' }],
    ['Connection closed by 198.51.100.50 port 46211 [preauth]',
      { type: 'connection_closed', ip: '198.51.100.50', port: '46211', preauth: true, rule: 'connection_closed' }],
    ['Connection reset by 203.0.113.99 port 40000 [preauth]',
      { type: 'connection_closed', ip: '203.0.113.99', port: '40000', preauth: true, rule: 'connection_reset' }],
    ['Received disconnect from 2001:db8::20 port 53301:11: disconnected by user',
      { type: 'connection_closed', ip: '2001:db8::20', port: '53301', preauth: false, rule: 'connection_reset' }],
    ['Did not receive identification string from 198.51.100.90 port 60001',
      { type: 'probe', ip: '198.51.100.90', port: '60001', preauth: false, rule: 'probe' }],
    ['banner exchange: Connection from 198.51.100.90 port 60002: invalid format',
      { type: 'probe', ip: '198.51.100.90', port: '60002', preauth: false, rule: 'probe' }],
    ['Unable to negotiate with 198.51.100.90 port 60003: no matching key exchange method found. Their offer: x [preauth]',
      { type: 'probe', ip: '198.51.100.90', port: '60003', preauth: true, rule: 'probe' }],
  ];
  for (const [message, expected] of cases) {
    const got = pick(msg(message));
    for (const [key, value] of Object.entries(expected)) {
      assert.deepEqual(got[key], value, message + ' → ' + key);
    }
  }
});

test('rsyslog "message repeated N times" counts the inner event N times', () => {
  const event = msg('message repeated 5 times: [ Failed password for root from 198.51.100.23 port 42100 ssh2]');
  assert.equal(event.eventType, 'failed');
  assert.equal(event.username, 'root');
  assert.equal(event.count, 5);
  assert.equal(event.rule, 'repeated:failed');
  assert.equal(eventCount(event), 5);
  assert.equal(eventCount(msg('Failed password for root from 198.51.100.23 port 42100 ssh2')), 1);
  // repeat of an unknown message, 0 times, absurd count or nested repeat → unknown
  for (const bad of [
    'message repeated 2 times: [ Server listening on :: port 22.]',
    'message repeated 0 times: [ Failed password for root from 192.0.2.1 port 1 ssh2]',
    `message repeated ${MAX_REPEAT_COUNT + 1} times: [ Failed password for root from 192.0.2.1 port 1 ssh2]`,
    'message repeated 2 times: [ message repeated 2 times: [ Failed password for root from 192.0.2.1 port 1 ssh2]]',
  ]) {
    assert.equal(msg(bad).eventType, 'unknown', bad);
  }
});

test('attacker-controlled user names with spaces cannot spoof the source address', () => {
  const spoof = msg('Invalid user x from 192.0.2.250 port 1 from 198.51.100.7 port 40001');
  assert.equal(spoof.username, 'x from 192.0.2.250 port 1');
  assert.equal(spoof.sourceIp, '198.51.100.7');
  assert.equal(spoof.sourcePort, '40001');
  const failed = msg('Failed password for invalid user john doe from 198.51.100.8 port 40002 ssh2');
  assert.deepEqual([failed.username, failed.sourceIp, failed.invalidUser], ['john doe', '198.51.100.8', true]);
  // pusta nazwa konta (sshd zapisuje dwie spacje)
  const empty = msg('Invalid user  from 198.51.100.9 port 40003');
  assert.equal(empty.eventType, 'invalid_user');
  assert.equal(empty.username, undefined);
  assert.equal(empty.sourceIp, '198.51.100.9');
});

test('malformed entries stay "unknown" and carry no address', () => {
  const bad = [
    'Failed password for root from 999.0.2.1 port 40000 ssh2',            // oktet > 255
    'Failed password for root from 192.0.2.01 port 40000 ssh2',           // zero wiodące
    'Failed password for root from 2001:db8:1:2:3 port 40000 ssh2',       // niepełny IPv6
    'Failed password for root from host.example.net port 40000 ssh2',     // nazwa hosta (UseDNS yes)
    'Failed password for root from 192.0.2.1 port 70000 ssh2',            // port > 65535
    'Failed password for root from 192.0.2.1 port abc ssh2',              // port nie jest liczbą
    'Failed password for root from 192.0.2.1',                            // brak portu
    'Accepted password for ops from 192.0.2.1 port 22 ssh2 trailing junk', // obcy sufiks
    'pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.1  user=root',
    'Server listening on :: port 22.',
    '',
  ];
  for (const message of bad) {
    const event = msg(message || 'x');
    assert.equal(event.eventType, 'unknown', message);
    assert.equal(event.sourceIp, undefined, message);
    assert.equal(event.hostname, 'guard-test', message);
  }
  // linie bez nagłówka sshd
  for (const line of ['garbage', 'Dec  9 10:00:00 guard-test CRON[1]: Failed password for root from 192.0.2.1 port 1 ssh2']) {
    const event = one(line);
    assert.equal(event.eventType, 'unknown');
    assert.equal(event.hostname, '—');
  }
});

test('boundary values: port 0 and 65535, IPv4-mapped IPv6, upper-case IPv6', () => {
  assert.equal(msg('Connection closed by 192.0.2.1 port 0 [preauth]').sourcePort, '0');
  assert.equal(msg('Connection closed by 192.0.2.1 port 65535 [preauth]').sourcePort, '65535');
  assert.equal(msg('Connection closed by 192.0.2.1 port 65536 [preauth]').eventType, 'unknown');
  assert.equal(msg('Connection closed by ::ffff:192.0.2.1 port 22 [preauth]').sourceIp, '::ffff:192.0.2.1');
  assert.equal(msg('Connection closed by 2001:DB8::1 port 22 [preauth]').sourceIp, '2001:DB8::1');
  assert.equal(parseMessage('Connection closed by 255.255.255.255 port 1').sourceIp, '255.255.255.255');
  assert.equal(parseMessage('Connection closed by 256.0.0.1 port 1'), null);
});

test('variants fixture: every line is classified as documented in README', async () => {
  const text = await readFile(path.join(root, 'fixtures/ssh-auth-variants.log'), 'utf8');
  const events = parseAuthLog(text);
  const byType = {};
  for (const event of events) byType[event.eventType] = (byType[event.eventType] ?? 0) + eventCount(event);
  assert.deepEqual(byType, {
    invalid_user: 4,
    failed: 3 + 6 + 5, // 3 nieistniejące konta, root 1 + 5 powtórzeń, deploy 5
    connection_closed: 5,
    auth_limit: 1,
    accepted: 2,
    probe: 3,
    unknown: 2, // pam_unix (celowo pomijany, dubluje "Failed password") i "Server listening"
  });
  assert.equal(events.length, 27);
});
