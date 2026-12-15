// Kontrakt: poprawny wpis za niekompletnym neutralnym wierszem.
// Jedna fizyczna linia = jeden wpis. Poprawny wpis w osobnej linii jest
// rozpoznawany niezależnie od urwanego wiersza przed nim; wpis doklejony
// w tej samej linii (brak \n) NIE jest odzyskiwany — parser nie szuka
// nagłówka syslog w środku linii (ochrona przed wstrzyknięciem w nazwie konta).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdtemp, writeFile, appendFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { parseAuthLog } from '../lib/auth-log.ts';
import { stopMonitor } from './helpers/monitor.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NEUTRAL_CUT = 'Aug 29 09:00:01 guard-test CRON[9]: (root) CM';
const VALID = 'Aug 29 09:00:02 guard-test sshd[2]: Failed password for root from 192.0.2.7 port 40001 ssh2';
const kinds = (content) => parseAuthLog(content).map((event) => [event.eventType, event.username ?? null]);

test('E1: valid entry on its own line after a cut neutral line is recognized', () => {
  assert.deepEqual(kinds(NEUTRAL_CUT + '\n' + VALID + '\n'), [['unknown', null], ['failed', 'root']]);
  assert.deepEqual(kinds(NEUTRAL_CUT + '\r\n' + VALID + '\r\n'), [['unknown', null], ['failed', 'root']]);
  assert.deepEqual(kinds('Aug 29 09:0\n' + VALID), [['unknown', null], ['failed', 'root']]);
  // neutralny wpis sshd (bez zdarzenia logowania), urwany
  assert.deepEqual(
    kinds('Aug 29 09:00:01 guard-test sshd[1]: Received disconn\n' + VALID),
    [['unknown', null], ['failed', 'root']],
  );
});

test('E2: the same entry glued to the cut line (no newline) is one unknown entry', () => {
  assert.deepEqual(kinds(NEUTRAL_CUT + VALID + '\n'), [['unknown', null]]);
});

// Ścieżka na żywo: monitor trzyma niedokończony wiersz do znaku nowej linii.
const port = 18791;
let dir;
let logFile;
let monitor;
const events = async () => (await fetch('http://127.0.0.1:' + port + '/events')).json();

before(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), 'guard-partial-'));
  logFile = path.join(dir, 'auth.log');
  await writeFile(logFile, '');
  monitor = spawn(process.execPath, ['scripts/ssh-monitor.mjs', '--file', logFile, '--port', String(port)], {
    cwd: root,
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  await new Promise((resolve) => monitor.stdout.once('data', resolve));
});

after(async () => {
  await stopMonitor(monitor);
  await rm(dir, { recursive: true, force: true });
});

test('monitor: cut neutral line is held until its newline, valid line follows intact', async () => {
  // CRON: urwany, potem dokończony — nie zawiera "sshd", więc nie trafia do panelu
  await appendFile(logFile, NEUTRAL_CUT);
  assert.deepEqual((await events()).lines, []);
  await appendFile(logFile, 'D (run-parts)\n' + VALID + '\n');
  assert.deepEqual((await events()).lines, [VALID]);
  // neutralny wpis sshd urwany w trakcie odpytania — nie może wyjść w kawałkach
  const neutralSshd = 'Aug 29 09:00:03 guard-test sshd[3]: Received disconnect from 192.0.2.7 port 40001:11: Bye [preauth]';
  await appendFile(logFile, neutralSshd.slice(0, 50));
  assert.deepEqual((await events()).lines, []);
  await appendFile(logFile, neutralSshd.slice(50) + '\n' + VALID + '\n');
  const { lines } = await events();
  assert.deepEqual(lines, [neutralSshd, VALID]);
  // "Received disconnect" jest rozpoznawany jako zamknięcie połączenia (bez konta)
  assert.deepEqual(kinds(lines.join('\n')), [['connection_closed', null], ['failed', 'root']]);
});

test('monitor: glued line is delivered as one line and the panel parser rejects it', async () => {
  await appendFile(logFile, NEUTRAL_CUT + VALID + '\n');
  const { lines } = await events();
  assert.deepEqual(lines, [NEUTRAL_CUT + VALID]);
  assert.deepEqual(kinds(lines.join('\n')), [['unknown', null]]);
});

test('monitor counts an oversized record once and resumes after its delimiter', async () => {
  await appendFile(logFile, 'x'.repeat(16 * 1024 + 1));
  const first = await events();
  assert.equal(first.dropped, 1);
  assert.deepEqual(first.lines, []);
  await appendFile(logFile, VALID + '\r\n' + VALID + '\n');
  const next = await events();
  assert.equal(next.dropped, 0);
  assert.deepEqual(next.lines, [VALID]);
});
