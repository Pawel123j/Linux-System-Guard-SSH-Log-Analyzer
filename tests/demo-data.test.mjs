// Bezpieczeństwo pokazu: dane demonstracyjne (fixtures/ i SAMPLE_LOG w
// app/page.tsx) mogą zawierać wyłącznie adresy dokumentacyjne
// (RFC 5737 / RFC 3849), loopback monitora i fikcyjne hosty.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { parseAuthLog } from '../lib/auth-log.ts';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DOC_V4 = [/^192\.0\.2\.\d+$/, /^198\.51\.100\.\d+$/, /^203\.0\.113\.\d+$/];
const isDocumentationIp = (ip) =>
  ip.includes(':') ? /^2001:db8:/i.test(ip) : DOC_V4.some((range) => range.test(ip));

function ipsIn(text) {
  const v4 = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
  const v6 = text.match(/\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b/gi) ?? [];
  return [...new Set([...v4, ...v6.filter((ip) => /:.*:/.test(ip) && !/^\d+:\d+:\d+$/.test(ip))])];
}

test('fixtures contain only documentation IPs, a fictional host and no e-mail', async () => {
  const files = (await readdir(path.join(root, 'fixtures'))).filter((name) => name.endsWith('.log'));
  assert.ok(files.length > 0);
  for (const name of files) {
    const text = await readFile(path.join(root, 'fixtures', name), 'utf8');
    const events = parseAuthLog(text);
    assert.ok(events.every((event) => event.hostname === 'guard-test'), name + ': host');
    for (const event of events) {
      if (event.sourceIp) assert.ok(isDocumentationIp(event.sourceIp), name + ': ' + event.sourceIp);
    }
    assert.deepEqual(ipsIn(text).filter((ip) => !isDocumentationIp(ip)), [], name);
    assert.doesNotMatch(text, /[\w.+-]+@[\w-]+\.[a-z]{2,}/i, name + ': e-mail');
  }
});

test('demo log built into the panel uses only documentation IPs', async () => {
  const source = await readFile(path.join(root, 'app/page.tsx'), 'utf8');
  const sample = source.slice(source.indexOf('const SAMPLE_LOG'), source.indexOf("].join('\\n');", source.indexOf('const SAMPLE_LOG')));
  const events = parseAuthLog(
    [...sample.matchAll(/'([^']*sshd[^']*)'/g)].map((match) => match[1]).join('\n'),
  );
  assert.ok(events.length >= 20);
  assert.ok(events.every((event) => event.eventType !== 'unknown'));
  for (const event of events) assert.ok(isDocumentationIp(event.sourceIp), event.sourceIp);
  // poza SAMPLE_LOG w kodzie dopuszczalny jest jedynie loopback monitora
  const other = ipsIn(source.replace(sample, '')).filter((ip) => !isDocumentationIp(ip));
  assert.deepEqual(other, ['127.0.0.1']);
});
