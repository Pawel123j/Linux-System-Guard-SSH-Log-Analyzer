// Parser wpisów sshd w dwóch formatach nagłówka:
// - klasyczny syslog BSD (RFC 3164): "Mmm dd hh:mm:ss host sshd[pid]: ...",
// - RFC 3339 (rsyslog RSYSLOG_FileFormat, journald --output=short-iso-precise):
//   "2026-08-29T09:00:01.000000+02:00 host sshd[pid]: ...",
// oraz liczniki wyświetlane w panelu. Bez zależności od React/DOM, żeby dało
// się je testować przez node:test.

export type EventType =
  | 'accepted'
  | 'failed'
  | 'invalid_user'
  | 'connection_closed'
  | 'unknown';

export type TimeFormat = 'syslog' | 'rfc3339';

export type AuthEvent = {
  id: string;
  timestamp: string;
  /** Format nagłówka, z którego pochodzi czas (brak dla nierozpoznanych linii). */
  timeFormat?: TimeFormat;
  /** Ten sam moment w UTC (ISO 8601, "Z"); tylko dla RFC 3339, bo syslog BSD nie ma roku ani strefy. */
  utcTimestamp?: string;
  hostname: string;
  pid?: string;
  eventType: EventType;
  authMethod?: string;
  username?: string;
  sourceIp?: string;
  sourcePort?: string;
  preauth?: boolean;
  invalidUser?: boolean;
  rawLine: string;
};

type Header = {
  timestamp: string;
  timeFormat: TimeFormat;
  utcTimestamp?: string;
  hostname: string;
  pid?: string;
  message: string;
};

// Reszta nagłówka po znaczniku czasu: "host sshd[pid]: komunikat".
const REST = String.raw`\s+(\S+)\s+sshd(?:\[(\d+)\])?:\s+(.*)$`;
const SYSLOG_HEADER = new RegExp(String.raw`^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})` + REST);
// RFC 3339 date-time: pełna data, "T", czas z opcjonalnym ułamkiem sekundy
// i obowiązkowym przesunięciem strefy ("Z" albo ±hh:mm).
const RFC3339_HEADER = new RegExp(
  String.raw`^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})` + REST,
);

function pad(value: number, width = 2): string {
  return String(value).padStart(width, '0');
}

/**
 * Rozpoznaje nagłówek wpisu sshd. Dla RFC 3339 sprawdza zakresy pól (miesiąc,
 * dzień w danym miesiącu, godzina, minuta, sekunda 00–60, strefa ±00:00–23:59);
 * niepoprawna data daje null, czyli „Nierozpoznany wpis”, tak jak nieznany format.
 */
function parseHeader(rawLine: string): Header | null {
  const syslog = rawLine.match(SYSLOG_HEADER);
  if (syslog) {
    return {
      timestamp: syslog[1].replace(/\s+/g, ' '),
      timeFormat: 'syslog',
      hostname: syslog[2],
      pid: syslog[3],
      message: syslog[4],
    };
  }

  const iso = rawLine.match(RFC3339_HEADER);
  if (!iso) return null;

  const [year, month, day, hour, minute, second] = iso.slice(1, 7).map(Number);
  const fraction = iso[7] ?? '';
  const zone = iso[8].toUpperCase();
  const daysInMonth = month >= 1 && month <= 12 ? new Date(Date.UTC(year, month, 0)).getUTCDate() : 0;
  if (day < 1 || day > daysInMonth || hour > 23 || minute > 59 || second > 60) return null;

  let offsetMinutes = 0;
  if (zone !== 'Z') {
    const offsetHours = Number(zone.slice(1, 3));
    const offsetMins = Number(zone.slice(4, 6));
    if (offsetHours > 23 || offsetMins > 59) return null;
    offsetMinutes = (zone[0] === '-' ? -1 : 1) * (offsetHours * 60 + offsetMins);
  }

  // Moment w UTC liczony arytmetycznie, bez strefy procesu ani przeglądarki.
  // Sekunda przestępna (60) przechodzi na następną minutę, jak w czasie POSIX.
  const millis = Date.UTC(year, month - 1, day, hour, minute, second) - offsetMinutes * 60_000;
  const utc = new Date(millis);
  const utcFraction = fraction ? (fraction + '00').slice(0, 4) : ''; // do milisekund
  const utcTimestamp =
    pad(utc.getUTCFullYear(), 4) + '-' + pad(utc.getUTCMonth() + 1) + '-' + pad(utc.getUTCDate()) +
    'T' + pad(utc.getUTCHours()) + ':' + pad(utc.getUTCMinutes()) + ':' + pad(utc.getUTCSeconds()) +
    utcFraction + 'Z';

  return {
    // Czas lokalny źródła z jego strefą, bez ułamka sekundy (pełny zapis jest w rawLine).
    timestamp:
      iso[1] + '-' + iso[2] + '-' + iso[3] + ' ' + iso[4] + ':' + iso[5] + ':' + iso[6] + ' ' +
      (zone === 'Z' ? 'UTC' : zone),
    timeFormat: 'rfc3339',
    utcTimestamp,
    hostname: iso[9],
    pid: iso[10],
    message: iso[11],
  };
}

export function parseAuthLog(content: string): AuthEvent[] {
  return content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((rawLine, index) => {
      const header = parseHeader(rawLine);

      if (!header) {
        return {
          id: index + '-' + rawLine,
          timestamp: '—',
          hostname: '—',
          eventType: 'unknown' as const,
          rawLine,
        };
      }

      const { hostname, pid, message } = header;
      const base = {
        id: index + '-' + rawLine,
        timestamp: header.timestamp,
        timeFormat: header.timeFormat,
        ...(header.utcTimestamp ? { utcTimestamp: header.utcTimestamp } : {}),
        hostname,
        pid,
        rawLine,
      };

      const accepted = message.match(
        /^Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/,
      );
      if (accepted) {
        return {
          ...base,
          eventType: 'accepted' as const,
          authMethod: accepted[1],
          username: accepted[2],
          sourceIp: accepted[3],
          sourcePort: accepted[4],
        };
      }

      const failed = message.match(
        /^Failed\s+(\S+)\s+for\s+(invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/,
      );
      if (failed) {
        return {
          ...base,
          eventType: 'failed' as const,
          authMethod: failed[1],
          invalidUser: Boolean(failed[2]),
          username: failed[3],
          sourceIp: failed[4],
          sourcePort: failed[5],
        };
      }

      const invalidUser = message.match(
        /^Invalid user\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/,
      );
      if (invalidUser) {
        return {
          ...base,
          eventType: 'invalid_user' as const,
          username: invalidUser[1],
          sourceIp: invalidUser[2],
          sourcePort: invalidUser[3],
          invalidUser: true,
        };
      }

      const closedInvalid = message.match(
        /^Connection closed by invalid user\s+(\S+)\s+(\S+)\s+port\s+(\d+)(.*)$/,
      );
      if (closedInvalid) {
        return {
          ...base,
          eventType: 'connection_closed' as const,
          username: closedInvalid[1],
          sourceIp: closedInvalid[2],
          sourcePort: closedInvalid[3],
          preauth: closedInvalid[4].includes('[preauth]'),
          invalidUser: true,
        };
      }

      const closedAuthenticating = message.match(
        /^Connection closed by authenticating user\s+(\S+)\s+(\S+)\s+port\s+(\d+)(.*)$/,
      );
      if (closedAuthenticating) {
        return {
          ...base,
          eventType: 'connection_closed' as const,
          username: closedAuthenticating[1],
          sourceIp: closedAuthenticating[2],
          sourcePort: closedAuthenticating[3],
          preauth: closedAuthenticating[4].includes('[preauth]'),
        };
      }

      const closed = message.match(
        /^Connection closed by\s+(\S+)\s+port\s+(\d+)(.*)$/,
      );
      if (closed) {
        return {
          ...base,
          eventType: 'connection_closed' as const,
          sourceIp: closed[1],
          sourcePort: closed[2],
          preauth: closed[3].includes('[preauth]'),
        };
      }

      return { ...base, eventType: 'unknown' as const };
    });
}

/**
 * Licznik karty „Rozpoznane obce konta”: liczba RÓŻNYCH nazw kont z wpisów
 * oznaczonych jako nieistniejący użytkownik (Invalid user / Failed … for
 * invalid user / Connection closed by invalid user). Jedna próba sshd
 * zostawia zwykle 2–3 takie wpisy dla tego samego konta, więc liczymy konta,
 * nie zdarzenia. Nazwy są porównywane dokładnie (z rozróżnieniem wielkości liter).
 */
export function countInvalidAccounts(events: AuthEvent[]): number {
  return new Set(
    events
      .filter((event) => event.invalidUser)
      .map((event) => event.username)
      .filter(Boolean),
  ).size;
}

/**
 * Kubełek osi „Aktywność w czasie” dla czasu wpisu: godzina z logu jako "HH:00".
 * Czas jest brany wprost z tekstu wpisu — dla syslog BSD to czas lokalny serwera
 * (bez roku i strefy), dla RFC 3339 godzina zapisana przy podanej strefie
 * (np. "2026-08-29 07:05:03 +02:00" → "07:00"). Nie jest przeliczany na strefę
 * przeglądarki. Dla wpisów bez czasu ("—") zwraca null.
 */
export function timelineHour(timestamp: string): string | null {
  const match = timestamp.match(/(\d{2}):\d{2}:\d{2}(?: (?:UTC|[+-]\d{2}:\d{2}))?$/);
  return match ? match[1] + ':00' : null;
}
