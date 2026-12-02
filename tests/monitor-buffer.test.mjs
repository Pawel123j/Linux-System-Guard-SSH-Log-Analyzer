// Kontrakt: rozmiar listy przy długiej lokalnej fiksturze (--from-start).
// /events oddaje najwyżej 500 linii na odpowiedź, w kolejności z pliku.
// Bufor trzyma najnowsze 5000 linii sshd; nadmiar najstarszych jest
// odrzucany, a ich liczbę raportuje pole `dropped` (zamiast cichej utraty).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { readMonitorPayload } from '../lib/monitor-payload.ts';
import { stopMonitor } from './helpers/monitor.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// N syntetycznych linii sshd + co 10. linia neutralna (CRON), którą monitor pomija.
function fixture(n) {
  const out = [];
  for (let i = 1; i <= n; i++) {
    out.push(`Aug 29 09:00:00 guard-test sshd[${i}]: Failed password for root from 192.0.2.7 port ${10000 + i} ssh2`);
    if (i % 10 === 0) out.push(`Aug 29 09:00:00 guard-test CRON[${i}]: (root) CMD (true)`);
  }
  return out.join('\n') + '\n';
}

async function drain(n, port) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'guard-buffer-'));
  const file = path.join(dir, 'auth.log');
  await writeFile(file, fixture(n));
  const monitor = spawn(
    process.execPath,
    ['scripts/ssh-monitor.mjs', '--file', file, '--from-start', '--port', String(port)],
    { cwd: root, stdio: ['ignore', 'pipe', 'inherit'] },
  );
  try {
    await new Promise((resolve) => monitor.stdout.once('data', resolve));
    const health = await (await fetch(`http://127.0.0.1:${port}/health`)).json();
    const responses = [];
    for (;;) {
      const payload = await (await fetch(`http://127.0.0.1:${port}/events`)).json();
      if (!payload.lines.length) break;
      responses.push(payload);
    }
    const pids = responses.flatMap((r) => r.lines).map((line) => Number(line.match(/sshd\[(\d+)\]/)[1]));
    return { health, responses, pids };
  } finally {
    await stopMonitor(monitor);
    await rm(dir, { recursive: true, force: true });
  }
}

test('5000 sshd lines: 10 x 500, all delivered in order, nothing dropped', async () => {
  const { health, responses, pids } = await drain(5000, 18792);
  assert.equal(health.pending, 5000);
  assert.equal(health.dropped, 0);
  assert.deepEqual(responses.map((r) => r.lines.length), Array(10).fill(500));
  assert.deepEqual(responses.map((r) => r.dropped), Array(10).fill(0));
  assert.deepEqual(pids, Array.from({ length: 5000 }, (_, i) => i + 1));
});

test('5001 sshd lines: newest 5000 kept, the 1 oldest is reported as dropped once', async () => {
  const { health, responses, pids } = await drain(5001, 18793);
  assert.equal(health.pending, 5000);
  assert.equal(health.dropped, 1);
  assert.equal(responses[0].lines.length, 500);
  assert.equal(responses[0].pending, 4500);
  assert.equal(responses[0].dropped, 1);
  assert.equal(readMonitorPayload(responses[0]).dropped, 1);
  assert.deepEqual(responses.slice(1).map((r) => r.dropped), Array(9).fill(0));
  assert.equal(pids.length, 5000);
  assert.equal(pids[0], 2);
  assert.equal(pids.at(-1), 5001);
});
