// Parser wpisów sshd (format syslog BSD: "Mmm dd hh:mm:ss host sshd[pid]: ...")
// oraz liczniki wyświetlane w panelu. Bez zależności od React/DOM, żeby dało
// się je testować przez node:test.

export type EventType =
  | 'accepted'
  | 'failed'
  | 'invalid_user'
  | 'connection_closed'
  | 'unknown';

export type AuthEvent = {
  id: string;
  timestamp: string;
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

export function parseAuthLog(content: string): AuthEvent[] {
  return content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((rawLine, index) => {
      const header = rawLine.match(
        /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd(?:\[(\d+)\])?:\s+(.*)$/,
      );

      if (!header) {
        return {
          id: index + '-' + rawLine,
          timestamp: '—',
          hostname: '—',
          eventType: 'unknown' as const,
          rawLine,
        };
      }

      const rawTimestamp = header[1];
      const hostname = header[2];
      const pid = header[3];
      const message = header[4];
      const base = {
        id: index + '-' + rawLine,
        timestamp: rawTimestamp.replace(/\s+/g, ' '),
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
 * Czas jest brany wprost z tekstu wpisu (czas lokalny serwera z syslog, bez roku
 * i strefy) — nie jest przeliczany na strefę przeglądarki. Dla wpisów bez czasu
 * ("—") zwraca null.
 */
export function timelineHour(timestamp: string): string | null {
  const match = timestamp.match(/(\d{2}):\d{2}:\d{2}$/);
  return match ? match[1] + ':00' : null;
}
