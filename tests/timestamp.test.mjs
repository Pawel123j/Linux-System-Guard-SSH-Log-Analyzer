// Kontrakt: prezentacja czasu jednego znanego wpisu SSH.
// Czas jest pokazywany tak, jak zapisał go syslog (czas lokalny serwera,
// bez roku i strefy), ze zwiniętymi spacjami; nie jest przeliczany na strefę
// przeglądarki. Oś „Aktywność w czasie” grupuje po godzinie z wpisu.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseAuthLog, timelineHour } from '../lib/auth-log.ts';

const entry = (stamp) =>
  stamp + ' guard-test sshd[3001]: Accepted publickey for deploy from 192.0.2.5 port 40000 ssh2';

test('one known entry keeps the source time verbatim', () => {
  const [event] = parseAuthLog(entry('Aug 29 07:05:03'));
  assert.equal(event.eventType, 'accepted');
  assert.equal(event.timestamp, 'Aug 29 07:05:03');
  assert.equal(timelineHour(event.timestamp), '07:00');
});

test('syslog space-padded day is shown with a single space, time unchanged', () => {
  const [event] = parseAuthLog(entry('Aug  9 07:05:03'));
  assert.equal(event.timestamp, 'Aug 9 07:05:03');
  assert.equal(timelineHour(event.timestamp), '07:00');
});

test('changing only the hour field moves the bucket, nothing else', () => {
  const [event] = parseAuthLog(entry('Aug 29 23:59:59'));
  assert.equal(event.timestamp, 'Aug 29 23:59:59');
  assert.equal(timelineHour(event.timestamp), '23:00');
});

test('result does not depend on the process time zone', () => {
  // Uruchom też z TZ=Asia/Tokyo / TZ=America/Los_Angeles — wynik ma być ten sam.
  const [event] = parseAuthLog(entry('Aug 29 00:30:00'));
  assert.equal(event.timestamp, 'Aug 29 00:30:00');
  assert.equal(timelineHour(event.timestamp), '00:00');
});

test('RFC 3339 entry shows the source time with its zone and buckets by that hour', () => {
  const [event] = parseAuthLog(entry('2026-08-29T07:05:03.000000+02:00'));
  assert.equal(event.eventType, 'accepted');
  assert.equal(event.timeFormat, 'rfc3339');
  assert.equal(event.timestamp, '2026-08-29 07:05:03 +02:00');
  assert.equal(event.utcTimestamp, '2026-08-29T05:05:03.000Z');
  assert.equal(timelineHour(event.timestamp), '07:00');
});

test('entries without a recognized time are left out of the timeline', () => {
  // RFC 3339 bez strefy nie jest poprawnym znacznikiem — czas byłby niejednoznaczny.
  const [event] = parseAuthLog(entry('2026-08-29T07:05:03.000000'));
  assert.equal(event.eventType, 'unknown');
  assert.equal(event.timestamp, '—');
  assert.equal(timelineHour(event.timestamp), null);
});
