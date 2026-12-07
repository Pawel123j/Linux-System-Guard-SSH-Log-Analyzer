// Kontrakt: licznik „Rozpoznane obce konta” dla trzech fikcyjnych zdarzeń
// dotyczących dwóch kont. Karta liczy różne konta, nie zdarzenia.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { countInvalidAccounts, parseAuthLog } from '../lib/auth-log.ts';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const line = (time, pid, message) => `Aug 29 ${time} guard-test sshd[${pid}]: ${message}`;

// 3 zdarzenia, 2 konta: alfa (2 wpisy jednej próby) + beta (1 wpis).
const THREE_EVENTS_TWO_ACCOUNTS = [
  line('09:00:01', 2001, 'Invalid user alfa from 192.0.2.10 port 40001'),
  line('09:00:02', 2001, 'Failed password for invalid user alfa from 192.0.2.10 port 40001 ssh2'),
  line('09:00:03', 2002, 'Invalid user beta from 192.0.2.10 port 40002'),
].join('\n');

test('3 invalid-user events for 2 accounts count as 2 accounts, not 3 events', () => {
  const events = parseAuthLog(THREE_EVENTS_TWO_ACCOUNTS);
  assert.deepEqual(
    events.map((event) => [event.eventType, event.username, event.invalidUser]),
    [
      ['invalid_user', 'alfa', true],
      ['failed', 'alfa', true],
      ['invalid_user', 'beta', true],
    ],
  );
  assert.equal(countInvalidAccounts(events), 2);
});

test('renaming the second account to the first one drops the counter to 1', () => {
  const events = parseAuthLog(THREE_EVENTS_TWO_ACCOUNTS.replace('user beta', 'user alfa'));
  assert.equal(events.length, 3);
  assert.equal(countInvalidAccounts(events), 1);
});

test('only invalid-user entries count; names are case-sensitive', () => {
  const events = parseAuthLog([
    line('09:01:00', 2003, 'Failed password for root from 192.0.2.11 port 40003 ssh2'),
    line('09:01:01', 2004, 'Connection closed by invalid user Alfa 192.0.2.11 port 40004 [preauth]'),
    line('09:01:02', 2005, 'Invalid user alfa from 192.0.2.11 port 40005'),
  ].join('\n'));
  assert.equal(countInvalidAccounts(events), 2);
  assert.equal(countInvalidAccounts(parseAuthLog(line('09:01:00', 1, 'Failed password for root from 192.0.2.11 port 1 ssh2'))), 0);
  assert.equal(countInvalidAccounts([]), 0);
});

test('the same events in RFC 3339 syslog format give the same counter', () => {
  const iso = THREE_EVENTS_TWO_ACCOUNTS.replace(/^Aug 29 (\d{2}:\d{2}:\d{2})/gm, '2026-08-29T$1.000000+00:00');
  const events = parseAuthLog(iso);
  assert.deepEqual(
    events.map((event) => [event.eventType, event.username, event.invalidUser]),
    [
      ['invalid_user', 'alfa', true],
      ['failed', 'alfa', true],
      ['invalid_user', 'beta', true],
    ],
  );
  assert.equal(countInvalidAccounts(events), 2);
});

test('bundled fixture keeps its previous result', async () => {
  const events = parseAuthLog(await readFile(path.join(root, 'fixtures/ssh-auth.log'), 'utf8'));
  assert.equal(events.length, 6);
  assert.equal(events.filter((event) => event.eventType !== 'unknown').length, 6);
  assert.equal(countInvalidAccounts(events), 1); // oracle (2 wpisy)
});
