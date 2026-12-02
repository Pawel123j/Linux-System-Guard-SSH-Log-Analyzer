// Kontrakt: start panelu według manifestu (package.json).
// `pnpm dev` i `pnpm start` mają nasłuchiwać tylko na loopback — tak jak
// lokalny monitor. Wystawienie panelu w sieci wymaga jawnego
// `pnpm start -- --hostname 0.0.0.0`. Sprawdzamy to parserem argumentów
// samego vinext, więc test nie wymaga builda ani wolnego portu.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const manifest = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8'));
const vinextRoot = path.join(root, 'node_modules', 'vinext');
const { parseArgs } = await import(pathToFileURL(path.join(vinextRoot, 'dist/cli-args.js')).href);

// vinext start: brak --hostname => 0.0.0.0 (cli.js, startCommand)
const startHost = (args) => parseArgs(args).hostname ?? '0.0.0.0';
const scriptArgs = (name) => {
  const [bin, command, ...args] = manifest.scripts[name].split(/\s+/);
  assert.equal(bin, 'vinext');
  return { command, args };
};

test('pnpm start binds the production panel to loopback only', () => {
  const { command, args } = scriptArgs('start');
  assert.equal(command, 'start');
  assert.equal(startHost(args), '127.0.0.1');
});

test('an explicit --hostname appended after the script still wins', () => {
  const { args } = scriptArgs('start');
  assert.equal(startHost([...args, '--hostname', '0.0.0.0']), '0.0.0.0');
});

test('vinext default for start (without the script flag) would be all interfaces', () => {
  assert.equal(startHost([]), '0.0.0.0');
});
