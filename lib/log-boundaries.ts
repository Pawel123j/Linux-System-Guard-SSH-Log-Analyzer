/** File imports are parsed in memory. Reject the entire file on overflow. */
export const MAX_IMPORT_BYTES = 8 * 1024 * 1024;
export const MAX_RECORD_LENGTH = 16 * 1024;
export const MAX_IMPORT_LINES = 50_000;

export function withinImportLimits(text: string): boolean {
  if (text.length > MAX_IMPORT_BYTES) return false;
  let start = 0;
  let lines = 0;
  while (start < text.length) {
    const newline = text.indexOf('\n', start);
    const end = newline === -1 ? text.length : newline;
    if (end - start > MAX_RECORD_LENGTH || ++lines > MAX_IMPORT_LINES) return false;
    start = end + 1;
  }
  return true;
}

/** Keep untrusted spreadsheet fields as text, including leading whitespace. */
export function csvValue(value?: string | number | boolean): string {
  const text = String(value ?? '');
  const safe = /^[=+@\-＝＋＠－]/u.test(text.trimStart()) || /^[\t\r\n]/u.test(text)
    ? "'" + text : text;
  return '"' + safe.replaceAll('"', '""') + '"';
}

/** Only accept literal host addresses as operands in the manual rule export. */
export function isHostAddress(input: string): boolean {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/u.test(input)) {
    return input.split('.').every((part) => String(Number(part)) === part && Number(part) <= 255);
  }
  if (input.length > 45 || !input.includes(':') || !/^[a-fA-F0-9:.]+$/u.test(input)) return false;
  try {
    return new URL('http://[' + input + ']/').hostname.startsWith('[');
  } catch {
    return false;
  }
}
