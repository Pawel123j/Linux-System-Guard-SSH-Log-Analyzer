// Kontrakt: wpisy sshd ze znacznikiem czasu RFC 3339 (rsyslog
// RSYSLOG_FileFormat / journalctl -o short-iso-precise) dają te same zdarzenia
// i liczniki co równoważne wpisy w klasycznym syslogu, a czas jest
// rozpoznany razem ze strefą (moment w UTC liczony bez strefy procesu).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { countInvalidAccounts, parseAuthLog, timelineHour } from '../lib/auth-log.ts';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// Pola zdarzenia, które nie zależą od formatu nagłówka.
const semantic = (event) => [
  event.eventType,
  event.hostname,
  event.pid ?? null,
  event.authMethod ?? null,
  event.username ?? null,
  event.sourceIp ?? null,
  event.sourcePort ?? null,
  Boolean(event.invalidUser),
  Boolean(event.preauth),
];

// Te same liczniki, które panel pokazuje na kartach i osi czasu.
function counters(events) {
  const byType = {};
  for (const event of events) byType[event.eventType] = (byType[event.eventType] ?? 0) + 1;
  const perIp = {};
  for (const event of events) {
    if (!event.sourceIp) continue;
    const current = (perIp[event.sourceIp] ??= { failed: 0, accepted: 0 });
    if (event.eventType === 'failed' || event.eventType === 'invalid_user') current.failed += 1;
    if (event.eventType === 'accepted') current.accepted += 1;
  }
  const timeline = {};
  for (const event of events) {
    const hour = timelineHour(event.timestamp);
    if (hour) timeline[hour] = (timeline[hour] ?? 0) + 1;
  }
  return { byType, perIp, timeline, invalidAccounts: countInvalidAccounts(events) };
}

const MESSAGES = [
  ['10:15:00', 3101, 'Accepted password for deploy from 192.0.2.20 port 50001 ssh2'],
  ['10:15:30', 3102, 'Accepted publickey for deploy from 2001:db8::20 port 50002 ssh2: ED25519 SHA256:Example'],
  ['10:16:00', 3103, 'Failed password for root from 198.51.100.40 port 50003 ssh2'],
  ['10:16:01', 3104, 'Failed password for invalid user admin from 198.51.100.40 port 50004 ssh2'],
  ['10:16:02', 3104, 'Invalid user admin from 198.51.100.40 port 50004'],
  ['11:00:00', 3105, 'Connection closed by invalid user admin 198.51.100.40 port 50005 [preauth]'],
  ['11:00:05', 3106, 'Connection closed by authenticating user root 203.0.113.9 port 50006 [preauth]'],
];
const classic = MESSAGES.map(([time, pid, msg]) => `Aug 29 ${time} guard-test sshd[${pid}]: ${msg}`).join('\n');
const rfc3339 = (zone, fraction = '.000000') =>
  MESSAGES.map(([time, pid, msg]) => `2026-08-29T${time}${fraction}${zone} guard-test sshd[${pid}]: ${msg}`).join('\n');

test('equivalent accepted and rejected logins parse identically in both formats', () => {
  const expected = parseAuthLog(classic);
  assert.ok(expected.every((event) => event.timeFormat === 'syslog'));
  for (const zone of ['+02:00', 'Z', '-05:30']) {
    for (const fraction of ['.000000', '.123', '']) {
      const events = parseAuthLog(rfc3339(zone, fraction));
      assert.ok(events.every((event) => event.timeFormat === 'rfc3339'), zone + fraction);
      assert.deepEqual(events.map(semantic), expected.map(semantic), zone + fraction);
    }
  }
});

test('counters and timeline buckets match between formats', () => {
  const expected = counters(parseAuthLog(classic));
  assert.deepEqual(expected, {
    byType: { accepted: 2, failed: 2, invalid_user: 1, connection_closed: 2 },
    perIp: {
      '192.0.2.20': { failed: 0, accepted: 1 },
      '2001:db8::20': { failed: 0, accepted: 1 },
      '198.51.100.40': { failed: 3, accepted: 0 },
      '203.0.113.9': { failed: 0, accepted: 0 },
    },
    timeline: { '10:00': 5, '11:00': 2 },
    invalidAccounts: 1,
  });
  assert.deepEqual(counters(parseAuthLog(rfc3339('+02:00'))), expected);
  assert.deepEqual(counters(parseAuthLog(rfc3339('Z'))), expected);
});

test('bundled RFC 3339 fixture matches the classic fixture', async () => {
  const read = (name) => readFile(path.join(root, 'fixtures', name), 'utf8');
  const classicEvents = parseAuthLog(await read('ssh-auth.log'));
  const isoEvents = parseAuthLog(await read('ssh-auth-rfc3339.log'));
  assert.equal(isoEvents.length, 6);
  assert.deepEqual(isoEvents.map(semantic), classicEvents.map(semantic));
  assert.deepEqual(counters(isoEvents), counters(classicEvents));
});

test('time zone is understood: local time shown, UTC moment computed', () => {
  const line = (stamp) => `${stamp} guard-test sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2`;
  const cases = [
    ['2026-08-29T09:00:01.000000+02:00', '2026-08-29 09:00:01 +02:00', '2026-08-29T07:00:01.000Z', '09:00'],
    ['2026-08-29T09:00:01Z', '2026-08-29 09:00:01 UTC', '2026-08-29T09:00:01Z', '09:00'],
    ['2026-08-29t09:00:01.5z', '2026-08-29 09:00:01 UTC', '2026-08-29T09:00:01.500Z', '09:00'],
    // przesunięcie zmienia dzień w UTC
    ['2026-12-31T23:30:00.987654-05:30', '2026-12-31 23:30:00 -05:30', '2027-01-01T05:00:00.987Z', '23:00'],
    ['2026-01-01T00:15:00+01:00', '2026-01-01 00:15:00 +01:00', '2025-12-31T23:15:00Z', '00:00'],
    ['2028-02-29T12:00:00-00:00', '2028-02-29 12:00:00 -00:00', '2028-02-29T12:00:00Z', '12:00'],
  ];
  for (const [stamp, shown, utc, hour] of cases) {
    const [event] = parseAuthLog(line(stamp));
    assert.equal(event.eventType, 'failed', stamp);
    assert.equal(event.timestamp, shown, stamp);
    assert.equal(event.utcTimestamp, utc, stamp);
    assert.equal(timelineHour(event.timestamp), hour, stamp);
  }
  // Ten sam moment zapisany w dwóch strefach to ten sam czas UTC.
  const [a] = parseAuthLog(line('2026-08-29T09:00:01+02:00'));
  const [b] = parseAuthLog(line('2026-08-29T07:00:01Z'));
  assert.equal(a.utcTimestamp, b.utcTimestamp);
  // Syslog BSD nie ma roku ani strefy — nie zgadujemy momentu UTC.
  const [classicEvent] = parseAuthLog(line('Aug 29 09:00:01'));
  assert.equal(classicEvent.utcTimestamp, undefined);
});

test('malformed RFC 3339 timestamps are rejected as unknown entries', () => {
  const line = (stamp) => `${stamp} guard-test sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2`;
  for (const stamp of [
    '2026-08-29T09:00:01',          // brak strefy
    '2026-08-29 09:00:01+02:00',    // spacja zamiast T (nagłówek byłby niejednoznaczny)
    '2026-13-01T09:00:01Z',         // miesiąc 13
    '2026-02-29T09:00:01Z',         // 29 lutego w roku nieprzestępnym
    '2026-04-31T09:00:01Z',         // 31 kwietnia
    '2026-08-29T24:00:00Z',         // godzina 24
    '2026-08-29T09:60:00Z',         // minuta 60
    '2026-08-29T09:00:61Z',         // sekunda 61
    '2026-08-29T09:00:01+24:00',    // strefa poza zakresem
    '2026-08-29T09:00:01+0200',     // strefa bez dwukropka
    '26-08-29T09:00:01Z',           // rok dwucyfrowy
  ]) {
    const [event] = parseAuthLog(line(stamp));
    assert.equal(event.eventType, 'unknown', stamp);
    assert.equal(event.timestamp, '—', stamp);
  }
});

test('a mixed log counts both formats together', () => {
  const mixed = [
    'Aug 29 10:00:00 guard-test sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2',
    '2026-08-29T10:00:01+02:00 guard-test sshd[2]: Failed password for root from 192.0.2.1 port 2 ssh2',
    '2026-08-29T10:00:02+02:00 guard-test CRON[3]: (root) CMD (true)',
  ].join('\n');
  const events = parseAuthLog(mixed);
  assert.deepEqual(events.map((event) => event.eventType), ['failed', 'failed', 'unknown']);
  assert.deepEqual(counters(events).timeline, { '10:00': 2 });
});
