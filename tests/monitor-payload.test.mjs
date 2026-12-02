// Kontrakt: „pusty log” a „utrata łączności ze źródłem zdarzeń”.
// Obie sytuacje dają z monitora HTTP 200 i `lines: []`; panel ma je
// rozróżnić po polu `error` (status 'aktywny' vs 'błąd').
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdtemp, writeFile, rename, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { readMonitorPayload } from '../lib/monitor-payload.ts';
import { stopMonitor } from './helpers/monitor.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const port = 18790;
const SYNTHETIC =
  'Aug 29 09:00:01 guard-test sshd[1001]: Failed password for root from 198.51.100.23 port 42100 ssh2\n';
let dir;
let logFile;
let monitor;

async function events() {
  const response = await fetch('http://127.0.0.1:' + port + '/events');
  assert.equal(response.status, 200);
  return response.json();
}

before(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), 'guard-monitor-'));
  logFile = path.join(dir, 'auth.log');
  await writeFile(logFile, SYNTHETIC);
  monitor = spawn(
    process.execPath,
    ['scripts/ssh-monitor.mjs', '--file', logFile, '--port', String(port)],
    { cwd: root, stdio: ['ignore', 'pipe', 'inherit'] },
  );
  await new Promise((resolve) => monitor.stdout.once('data', resolve));
});

after(async () => {
  await stopMonitor(monitor);
  await rm(dir, { recursive: true, force: true });
});

test('quiet but readable log stays "aktywny" with no lines', async () => {
  const payload = await events();
  assert.deepEqual(payload.lines, []);
  assert.equal(payload.error, null);
  assert.deepEqual(readMonitorPayload(payload), {
    lines: [],
    dropped: 0,
    sourceError: null,
    status: 'aktywny',
  });
});

test('lost log source is "błąd" although lines are empty too', async () => {
  await rename(logFile, logFile + '.rotated');
  const payload = await events();
  assert.deepEqual(payload.lines, []);
  assert.match(payload.error, /ENOENT/);
  const poll = readMonitorPayload(payload);
  assert.equal(poll.status, 'błąd');
  assert.deepEqual(poll.lines, []);
  assert.match(poll.sourceError, /ENOENT/);
});

test('recreated empty log returns to "aktywny"', async () => {
  await writeFile(logFile, '');
  assert.equal(readMonitorPayload(await events()).status, 'aktywny');
});

test('keeps lines delivered together with an error and ignores junk', () => {
  assert.deepEqual(
    readMonitorPayload({ lines: ['a sshd line', 7, null], error: 'EACCES: permission denied' }),
    { lines: ['a sshd line'], dropped: 0, sourceError: 'EACCES: permission denied', status: 'błąd' },
  );
  for (const payload of [null, 'x', {}, { lines: 'x' }, { error: '' }, { error: 42 }, { dropped: -1 }, { dropped: 1.5 }, { dropped: '3' }]) {
    assert.deepEqual(readMonitorPayload(payload), { lines: [], dropped: 0, sourceError: null, status: 'aktywny' });
  }
});
