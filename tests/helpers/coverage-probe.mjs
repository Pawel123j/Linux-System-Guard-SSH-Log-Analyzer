// Mała partia dla testu zakresu coverage (tests/coverage-scope.test.mjs):
// wczytuje jeden moduł z lib/ i uruchamia monitor w procesie potomnym.
// Nie pasuje do wzorca *.test.mjs, więc nie biegnie w zwykłym `pnpm test`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { readMonitorPayload } from '../../lib/monitor-payload.ts';
import { stopMonitor } from './monitor.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const port = Number(process.env.PROBE_PORT ?? 18799);

test('probe: monitor child process + lib module', async () => {
  const monitor = spawn(
    process.execPath,
    ['scripts/ssh-monitor.mjs', '--file', 'fixtures/ssh-auth.log', '--port', String(port)],
    { cwd: root, stdio: ['ignore', 'pipe', 'inherit'] },
  );
  try {
    await new Promise((resolve) => monitor.stdout.once('data', resolve));
    const payload = await (await fetch(`http://127.0.0.1:${port}/events`)).json();
    assert.equal(readMonitorPayload(payload).status, 'aktywny');
  } finally {
    await stopMonitor(monitor);
  }
});
