#!/usr/bin/env node

import http from 'node:http';
import { open, stat } from 'node:fs/promises';

function readOption(name) {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

const logFile = readOption('--file');
const parsedPort = Number(readOption('--port') ?? '8789');
const port = Number.isInteger(parsedPort) && parsedPort > 0 ? parsedPort : 8789;
const fromStart = process.argv.includes('--from-start');

// Linie auth.log zawierają adresy IP i nazwy kont, więc odpowiedzi nie mogą
// być czytelne dla dowolnej strony otwartej w przeglądarce (CORS "*").
// Domyślnie dozwolone są tylko lokalne originy (np. `pnpm dev`); panel
// hostowany pod innym adresem dodaje się jawnie: --allow-origin https://...
const allowedOrigins = new Set(
  (readOption('--allow-origin') ?? '')
    .split(',')
    .map((origin) => origin.trim().replace(/\/+$/, ''))
    .filter(Boolean),
);
const LOCAL_ORIGIN = /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?$/;
const allowedHosts = new Set([
  '127.0.0.1:' + port,
  'localhost:' + port,
  '[::1]:' + port,
]);
// Jednorazowy odczyt jest ograniczony, żeby duży log (np. --from-start)
// nie był ładowany do pamięci w całości.
const MAX_READ_BYTES = 8 * 1024 * 1024;
// Bufor czekających linii trzyma najnowsze MAX_PENDING_LINES; starsze są
// odrzucane, a ich liczba trafia do pola `dropped`, żeby utrata nie była cicha.
const MAX_PENDING_LINES = 5000;
const MAX_LINES_PER_RESPONSE = 500;

function isOriginAllowed(origin) {
  if (!origin) return false;
  return LOCAL_ORIGIN.test(origin) || allowedOrigins.has(origin);
}

if (!logFile) {
  console.error(
    'Użycie: node scripts/ssh-monitor.mjs --file /var/log/auth.log [--port 8789] [--from-start]',
  );
  process.exit(1);
}

let offset = 0;
const MAX_RECORD_BYTES = 16 * 1024;
let partialLine = Buffer.alloc(0);
let discarding = false;

// Work on bytes so a read boundary cannot split a UTF-8 character. Discard
// through the next newline after overflow, even across several reads.
function queueRecords(chunk) {
  let start = 0;
  while (start < chunk.length) {
    const newline = chunk.indexOf(10, start);
    const end = newline === -1 ? chunk.length : newline;
    if (!discarding && partialLine.length + end - start > MAX_RECORD_BYTES) {
      discarding = true;
      partialLine = Buffer.alloc(0);
      droppedLines += 1;
    }
    if (!discarding) {
      const segment = chunk.subarray(start, end);
      const record = partialLine.length ? Buffer.concat([partialLine, segment]) : segment;
      if (newline === -1) {
        partialLine = Buffer.from(record);
        return;
      }
      partialLine = Buffer.alloc(0);
      if (record.includes('sshd')) {
        pendingLines.push(record.toString('utf8').replace(/\r$/, ''));
        // Compact in batches to keep the queue bounded during a large read.
        if (pendingLines.length === 2 * MAX_PENDING_LINES) {
          pendingLines = pendingLines.slice(MAX_PENDING_LINES);
          droppedLines += MAX_PENDING_LINES;
        }
      }
    }
    if (newline === -1) break;
    discarding = false;
    start = end + 1;
  }
}
let pendingLines = [];
let droppedLines = 0;
let lastError = null;
let collecting = false;

async function initialize() {
  const fileInfo = await stat(logFile);
  offset = fromStart ? 0 : fileInfo.size;
  if (fromStart) await collectChanges();
}

async function collectChanges() {
  if (collecting) return;
  collecting = true;

  try {
    const fileInfo = await stat(logFile);
    if (fileInfo.size < offset) {
      offset = 0;
      partialLine = Buffer.alloc(0);
      discarding = false;
    }
    if (fileInfo.size === offset) {
      lastError = null;
      return;
    }

    const bytesToRead = Math.min(fileInfo.size - offset, MAX_READ_BYTES);
    const buffer = Buffer.alloc(bytesToRead);
    const fileHandle = await open(logFile, 'r');
    try {
      const { bytesRead } = await fileHandle.read(buffer, 0, bytesToRead, offset);
      queueRecords(buffer.subarray(0, bytesRead));
      offset += bytesRead;
    } finally {
      await fileHandle.close();
    }

    if (pendingLines.length > MAX_PENDING_LINES) {
      droppedLines += pendingLines.length - MAX_PENDING_LINES;
      pendingLines = pendingLines.slice(-MAX_PENDING_LINES);
    }
    lastError = null;
  } catch (error) {
    lastError =
      error instanceof Error ? error.message : 'Nieznany błąd odczytu logu';
  } finally {
    collecting = false;
  }
}

function sendJson(request, response, statusCode, payload) {
  const headers = {
    'Cache-Control': 'no-store',
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    Vary: 'Origin',
  };
  const origin = request.headers.origin;
  if (isOriginAllowed(origin)) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Access-Control-Allow-Methods'] = 'GET, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type';
    // Chrome Private Network Access: strona HTTPS -> serwis na loopback.
    headers['Access-Control-Allow-Private-Network'] = 'true';
  }
  response.writeHead(statusCode, headers);
  response.end(statusCode === 204 ? undefined : JSON.stringify(payload));
}

await initialize();

const server = http.createServer(async (request, response) => {
  // Ochrona przed DNS rebinding: obca domena wskazująca na 127.0.0.1
  // przyszłaby z własnym nagłówkiem Host.
  if (!allowedHosts.has(String(request.headers.host ?? '').toLowerCase())) {
    sendJson(request, response, 421, { error: 'Nieprawidłowy nagłówek Host.' });
    return;
  }

  const origin = request.headers.origin;
  if (origin && !isOriginAllowed(origin)) {
    sendJson(request, response, 403, {
      error: 'Origin niedozwolony. Uruchom monitor z --allow-origin ' + origin,
    });
    return;
  }

  if (request.method === 'OPTIONS') {
    sendJson(request, response, 204, {});
    return;
  }

  const requestUrl = new URL(
    request.url ?? '/',
    'http://127.0.0.1:' + port,
  );

  if (request.method !== 'GET') {
    sendJson(request, response, 405, { error: 'Dozwolone jest tylko GET.' });
    return;
  }

  if (requestUrl.pathname === '/health') {
    await collectChanges();
    sendJson(request, response, 200, {
      ok: !lastError,
      pending: pendingLines.length,
      dropped: droppedLines,
      error: lastError,
    });
    return;
  }

  if (requestUrl.pathname === '/events') {
    await collectChanges();
    const lines = pendingLines.splice(0, MAX_LINES_PER_RESPONSE);
    // Liczba linii odrzuconych z bufora od poprzedniej odpowiedzi /events.
    const dropped = droppedLines;
    droppedLines = 0;
    sendJson(request, response, 200, {
      lines,
      pending: pendingLines.length,
      dropped,
      error: lastError,
    });
    return;
  }

  sendJson(request, response, 404, { error: 'Nie znaleziono endpointu.' });
});

server.listen(port, '127.0.0.1', () => {
  console.log(
    'System Guard monitor działa na http://127.0.0.1:' +
      port +
      ' i czyta: ' +
      logFile,
  );
});

process.on('SIGINT', () => {
  server.close(() => process.exit(0));
});
