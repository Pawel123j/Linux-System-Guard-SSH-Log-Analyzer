// Parser wpisów sshd (także procesów sshd-session / sshd-auth z OpenSSH 9.8+)
// w dwóch formatach nagłówka:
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
  | 'auth_limit'
  | 'probe'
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
  /**
   * Ile razy zdarzenie wystąpiło. Większe od 1 tylko dla linii rsyslog
   * "message repeated N times: [ … ]"; liczniki i reguły ryzyka liczą je N razy.
   */
  count?: number;
  /** Identyfikator wzorca, który rozpoznał wpis (wyjaśnienie klasyfikacji). */
  rule?: string;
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
// Nazwa procesu: sshd, a od OpenSSH 9.8 także sshd-session (i sshd-auth od 10.0).
const REST = String.raw`\s+(\S+)\s+sshd(?:-session|-auth)?(?:\[(\d+)\])?:\s+(.*)$`;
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

      const parsed = parseMessage(message);
      if (!parsed) return { ...base, eventType: 'unknown' as const };
      return { ...base, ...parsed };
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

/** Waga zdarzenia w licznikach: 1 albo N dla "message repeated N times". */
export function eventCount(event: Pick<AuthEvent, 'count'>): number {
  return event.count ?? 1;
}

type MessageFields = Omit<
  AuthEvent,
  'id' | 'timestamp' | 'timeFormat' | 'utcTimestamp' | 'hostname' | 'pid' | 'rawLine'
>;

/** Górna granica N w "message repeated N times" (ochrona liczników przed absurdalną wartością). */
export const MAX_REPEAT_COUNT = 1_000_000;

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/** Tylko dosłowny adres IPv4/IPv6; nazwa hosta (UseDNS yes) i śmieci nie przechodzą. */
function isIpAddress(value: string): boolean {
  if (IPV4.test(value)) {
    return value.split('.').every((part) => String(Number(part)) === part && Number(part) <= 255);
  }
  if (value.length > 45 || !value.includes(':') || !/^[a-fA-F0-9:.]+$/.test(value)) return false;
  try {
    return new URL('http://[' + value + ']/').hostname.startsWith('[');
  } catch {
    return false;
  }
}

function isPort(value: string): boolean {
  return /^\d{1,5}$/.test(value) && Number(value) <= 65535;
}

function withEndpoint(
  ip: string,
  port: string | undefined,
  fields: MessageFields,
): MessageFields | null {
  if (!isIpAddress(ip)) return null;
  if (port !== undefined && !isPort(port)) return null;
  return port === undefined
    ? { ...fields, sourceIp: ip }
    : { ...fields, sourceIp: ip, sourcePort: port };
}

// Nazwa konta w sshd pochodzi od klienta i może zawierać spacje, a nawet tekst
// "from 192.0.2.1 port 1". sshd zawsze dopisuje prawdziwy adres i port NA
// KOŃCU komunikatu, dlatego nazwa jest dopasowywana zachłannie (.*), a adres,
// port i dozwolony sufiks są zakotwiczone do końca linii.
const SUFFIX = String.raw`(?: ssh2(?:: .*?)?)?( \[preauth\])?$`;

type Pattern = {
  rule: string;
  re: RegExp;
  build: (m: RegExpMatchArray) => MessageFields | null;
};

const PATTERNS: Pattern[] = [
  {
    rule: 'accepted',
    re: new RegExp(String.raw`^Accepted (\S+) for (.+) from (\S+) port (\S+)` + SUFFIX),
    build: (m) =>
      withEndpoint(m[3], m[4], { eventType: 'accepted', authMethod: m[1], username: m[2] }),
  },
  {
    rule: 'failed',
    re: new RegExp(String.raw`^Failed (\S+) for (invalid user )?(.*) from (\S+) port (\S+)` + SUFFIX),
    build: (m) =>
      withEndpoint(m[4], m[5], {
        eventType: 'failed',
        authMethod: m[1],
        invalidUser: Boolean(m[2]),
        username: m[3] || undefined,
      }),
  },
  {
    rule: 'invalid_user',
    re: /^Invalid user (.*) from (\S+) port (\S+)( \[preauth\])?$/,
    build: (m) =>
      withEndpoint(m[2], m[3], {
        eventType: 'invalid_user',
        username: m[1] || undefined,
        invalidUser: true,
      }),
  },
  {
    rule: 'auth_limit',
    re: new RegExp(
      String.raw`^(?:error: )?maximum authentication attempts exceeded for (invalid user )?(.*) from (\S+) port (\S+)` +
        SUFFIX,
    ),
    build: (m) =>
      withEndpoint(m[3], m[4], {
        eventType: 'auth_limit',
        username: m[2] || undefined,
        invalidUser: Boolean(m[1]),
        preauth: Boolean(m[5]),
      }),
  },
  {
    // "Connection closed by …", "Disconnected from …",
    // "Disconnecting invalid user x 192.0.2.1 port 1: Too many authentication failures"
    rule: 'connection_closed',
    re: /^(?:Connection closed by|Disconnected from|Disconnecting) (?:(invalid user|authenticating user|user) (.*) )?(\S+) port (\S+?)(?::? [^[]*)?( \[preauth\])?$/,
    build: (m) =>
      withEndpoint(m[3], m[4], {
        eventType: 'connection_closed',
        ...(m[1] ? { username: m[2] || undefined } : {}),
        ...(m[1] === 'invalid user' ? { invalidUser: true } : {}),
        preauth: Boolean(m[5]),
      }),
  },
  {
    rule: 'connection_reset',
    re: /^(?:Connection reset by|Received disconnect from) (\S+) port (\d+)(?::.*?)?( \[preauth\])?$/,
    build: (m) =>
      withEndpoint(m[1], m[2], { eventType: 'connection_closed', preauth: Boolean(m[3]) }),
  },
  {
    // Połączenia bez poprawnego powitania SSH: typowy ślad skanerów portów.
    rule: 'probe',
    re: /^(?:Did not receive identification string from|banner exchange: Connection from|Unable to negotiate with|Bad protocol version identification '.*' from) (\S+)(?: port (\d+))?(?:: .*?)?( \[preauth\])?$/,
    build: (m) => withEndpoint(m[1], m[2], { eventType: 'probe', preauth: Boolean(m[3]) }),
  },
];

const REPEATED = /^message repeated (\d+) times: \[ ?(.*)\]$/;

/**
 * Rozpoznaje treść komunikatu sshd (bez nagłówka). Zwraca null dla nieznanego
 * komunikatu oraz dla znanego komunikatu z niepoprawnym adresem IP (np. nazwa
 * hosta przy UseDNS yes) albo portem spoza 0–65535.
 */
export function parseMessage(message: string): MessageFields | null {
  const repeated = message.match(REPEATED);
  if (repeated) {
    const times = Number(repeated[1]);
    if (!Number.isSafeInteger(times) || times < 1 || times > MAX_REPEAT_COUNT) return null;
    const inner = parseMessage(repeated[2]);
    if (!inner || inner.count) return null;
    return { ...inner, count: times, rule: 'repeated:' + inner.rule };
  }
  for (const { rule, re, build } of PATTERNS) {
    const match = message.match(re);
    if (!match) continue;
    const fields = build(match);
    return fields ? { ...fields, rule } : null;
  }
  return null;
}
