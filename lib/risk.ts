// Reguły oceny ryzyka adresów IP na podstawie zdarzeń sshd. Każdy punkt
// wyniku ma czytelne uzasadnienie (`reasons`), które panel pokazuje przy
// adresie. To heurystyka na progach, nie model statystyczny ani ML.

import type { AuthEvent } from './auth-log';

export type RiskLevel = 'Wysokie' | 'Średnie' | 'Niskie';

export type SecurityPolicy = {
  highFailureThreshold: number;
  mediumFailureThreshold: number;
  rootAttemptThreshold: number;
  trustedIps: string[];
  trustedUsers: string[];
};

export type RiskReason = {
  /** Stały identyfikator reguły (do testów i eksportu). */
  rule: string;
  points: number;
  text: string;
};

export type IpSummary = {
  ip: string;
  total: number;
  failed: number;
  accepted: number;
  /** Liczba RÓŻNYCH nieistniejących kont, których próbowano z tego adresu. */
  invalidUsers: number;
  /** Nieudane logowania na konto root (bez zamknięć połączeń i limitów). */
  rootAttempts: number;
  authLimits: number;
  probes: number;
  /** Nieudane próby na konta z listy zaufanych, pominięte w ocenie. */
  ignoredTrustedFailures: number;
  /** Udane logowanie po co najmniej progu średniego nieudanych prób. */
  successAfterFailures: boolean;
  users: string[];
  firstSeen: string;
  lastSeen: string;
  risk: RiskLevel;
  score: number;
  reasons: RiskReason[];
};

export const DEFAULT_POLICY: SecurityPolicy = {
  highFailureThreshold: 10,
  mediumFailureThreshold: 5,
  rootAttemptThreshold: 3,
  trustedIps: [],
  trustedUsers: [],
};

/** Progi poziomu: ≥ 5 punktów to Wysokie, ≥ 2 to Średnie. */
export const HIGH_SCORE = 5;
export const MEDIUM_SCORE = 2;
/** Ile połączeń bez powitania SSH z jednego adresu uznajemy za skan. */
export const PROBE_THRESHOLD = 3;

const weight = (event: AuthEvent) => event.count ?? 1;

type Counters = Omit<IpSummary, 'risk' | 'score' | 'reasons' | 'users'> & {
  userSet: Set<string>;
  invalidSet: Set<string>;
};

function levelFor(score: number): RiskLevel {
  return score >= HIGH_SCORE ? 'Wysokie' : score >= MEDIUM_SCORE ? 'Średnie' : 'Niskie';
}

export function calculateRisk(
  summary: Omit<IpSummary, 'risk' | 'score' | 'reasons'>,
  policy: SecurityPolicy,
  trusted: boolean,
): { score: number; risk: RiskLevel; reasons: RiskReason[] } {
  if (trusted) {
    return {
      score: 0,
      risk: 'Niskie',
      reasons: [{ rule: 'trusted_ip', points: 0, text: 'Adres jest na liście zaufanych IP — reguły ryzyka pominięte.' }],
    };
  }

  const reasons: RiskReason[] = [];
  const add = (rule: string, points: number, text: string) => reasons.push({ rule, points, text });
  const { failed } = summary;
  const lowFailure = Math.max(1, policy.mediumFailureThreshold - 2);

  if (failed >= policy.highFailureThreshold) {
    add('failures_high', 5, failed + ' nieudanych logowań (próg wysoki: ' + policy.highFailureThreshold + ').');
  } else if (failed >= policy.mediumFailureThreshold) {
    add('failures_medium', 3, failed + ' nieudanych logowań (próg średni: ' + policy.mediumFailureThreshold + ').');
  } else if (failed >= lowFailure) {
    add('failures_low', 1, failed + ' nieudane logowania (sygnał wstępny od ' + lowFailure + ').');
  }

  if (summary.invalidUsers >= 4) {
    add('invalid_accounts_many', 3, summary.invalidUsers + ' różnych nieistniejących kont — zgadywanie nazw użytkowników.');
  } else if (summary.invalidUsers >= 2) {
    add('invalid_accounts_some', 2, summary.invalidUsers + ' różne nieistniejące konta.');
  }

  if (summary.rootAttempts >= policy.rootAttemptThreshold) {
    add('root_attempts', 2, summary.rootAttempts + ' nieudanych logowań na root (próg: ' + policy.rootAttemptThreshold + ').');
  }

  if (failed >= policy.mediumFailureThreshold && summary.users.length >= 3) {
    add('broad_targeting', 2, 'Próby na ' + summary.users.length + ' różnych kontach przy ' + failed + ' porażkach.');
  }

  if (summary.successAfterFailures) {
    add(
      'success_after_failures',
      3,
      'Udane logowanie po serii nieudanych prób — sprawdź, czy to właściciel konta, a nie odgadnięte hasło.',
    );
  }

  if (summary.authLimits > 0) {
    add('auth_limit', 1, 'sshd przerwał ' + summary.authLimits + '× sesję po przekroczeniu MaxAuthTries.');
  }

  if (summary.probes >= PROBE_THRESHOLD) {
    add('probes', 1, summary.probes + ' połączeń bez poprawnego powitania SSH (typowe dla skanerów).');
  }

  if (summary.ignoredTrustedFailures > 0) {
    add('trusted_users_ignored', 0, 'Pominięto ' + summary.ignoredTrustedFailures + ' nieudanych prób na zaufane konta.');
  }

  const score = reasons.reduce((sum, reason) => sum + reason.points, 0);
  return { score, risk: levelFor(score), reasons };
}

/**
 * Grupuje zdarzenia po adresie źródłowym i liczy ryzyko. Zdarzenia bez adresu
 * (np. nierozpoznane wpisy) są pomijane. Kolejność zdarzeń ma znaczenie dla
 * reguły „udane logowanie po serii porażek”: liczą się porażki PRZED sukcesem.
 */
export function makeIpSummaries(
  events: AuthEvent[],
  policy: SecurityPolicy = DEFAULT_POLICY,
): IpSummary[] {
  const trustedIps = new Set(policy.trustedIps.map((ip) => ip.trim().toLowerCase()).filter(Boolean));
  const trustedUsers = new Set(policy.trustedUsers.map((user) => user.trim()).filter(Boolean));
  const summaries = new Map<string, Counters>();

  events.forEach((event) => {
    if (!event.sourceIp) return;
    const n = weight(event);
    const current: Counters = summaries.get(event.sourceIp) ?? {
      ip: event.sourceIp,
      total: 0,
      failed: 0,
      accepted: 0,
      invalidUsers: 0,
      rootAttempts: 0,
      authLimits: 0,
      probes: 0,
      ignoredTrustedFailures: 0,
      successAfterFailures: false,
      userSet: new Set<string>(),
      invalidSet: new Set<string>(),
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
    };

    current.total += n;
    current.lastSeen = event.timestamp;
    const trustedUser = Boolean(event.username && !event.invalidUser && trustedUsers.has(event.username));

    if (event.eventType === 'failed') {
      if (trustedUser) {
        current.ignoredTrustedFailures += n;
      } else {
        current.failed += n;
        if (event.username === 'root' && !event.invalidUser) current.rootAttempts += n;
      }
    }
    if (event.eventType === 'accepted') {
      current.accepted += n;
      if (current.failed >= policy.mediumFailureThreshold) current.successAfterFailures = true;
    }
    if (event.eventType === 'auth_limit') current.authLimits += n;
    if (event.eventType === 'probe') current.probes += n;
    if (event.invalidUser && event.username) current.invalidSet.add(event.username);
    if (event.username) current.userSet.add(event.username);
    summaries.set(event.sourceIp, current);
  });

  return [...summaries.values()]
    .map(({ userSet, invalidSet, ...summary }) => {
      const withUsers = { ...summary, invalidUsers: invalidSet.size, users: [...userSet] };
      const trusted = trustedIps.has(withUsers.ip.toLowerCase());
      return { ...withUsers, ...calculateRisk(withUsers, policy, trusted) };
    })
    .sort((first, second) => second.score - first.score || second.failed - first.failed || second.total - first.total);
}
