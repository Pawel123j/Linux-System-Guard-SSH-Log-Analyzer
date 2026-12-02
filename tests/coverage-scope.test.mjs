// Kontrakt: zakres plików faktycznie zmierzonych w raporcie coverage.
// `pnpm test:coverage` ma mierzyć kod produkcyjny z lib/ i scripts/ —
// także scripts/ssh-monitor.mjs, który testy uruchamiają w procesie
// potomnym — a nie liczyć plików testów. app/page.tsx (komponent React)
// nie jest wczytywany przez node:test i nie pojawia się w raporcie.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const manifest = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8'));

// Argumenty skryptu z manifestu (pojedyncze cudzysłowy jak w sh), z globem
// testów podmienionym na małą partię.
function coverageArgs() {
  const tokens = manifest.scripts['test:coverage'].match(/(?:[^\s']+|'[^']*')+/g).map((t) => t.replaceAll("'", ''));
  assert.equal(tokens.shift(), 'node');
  const glob = tokens.indexOf('tests/**/*.test.mjs');
  assert.ok(glob >= 0, 'skrypt test:coverage musi uruchamiać tests/**/*.test.mjs');
  tokens[glob] = 'tests/helpers/coverage-probe.mjs';
  return tokens;
}

function cleanEnv() {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  delete env.NODE_V8_COVERAGE;
  return env;
}

function reportedFiles(output) {
  const report = output.slice(output.indexOf('start of coverage report'), output.indexOf('end of coverage report'));
  const files = [];
  const dirs = []; // katalogi wg poziomu wcięcia (1 spacja = 1 poziom)
  for (const line of report.split('\n')) {
    const match = line.match(/^# (\s*)(\S+)\s+\|\s*([\d.]*)\s*\|/);
    if (!match || match[2] === 'file' || match[2] === 'all') continue;
    const depth = match[1].length;
    dirs.length = depth;
    if (!match[3]) dirs[depth] = match[2];
    else files.push([...dirs.slice(0, depth), match[2]].join('/'));
  }
  return files.sort();
}

test('coverage report measures lib/ and the monitor child process, not tests', async () => {
  const { stdout } = await promisify(execFile)(process.execPath, [...coverageArgs(), '--test-reporter=tap'], {
    cwd: root,
    // Zagnieżdżony `node --test` nie może dziedziczyć kontekstu bieżącego
    // runnera (inaczej wypisuje wynik w formacie wewnętrznym, nie raport).
    env: { ...cleanEnv(), PROBE_PORT: '18798' },
  });
  assert.match(stdout, /# pass 1/);
  assert.deepEqual(reportedFiles(stdout), ['lib/monitor-payload.ts', 'scripts/ssh-monitor.mjs']);
});
