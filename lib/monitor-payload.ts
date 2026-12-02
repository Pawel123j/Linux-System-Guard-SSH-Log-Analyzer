// Interpretacja odpowiedzi lokalnego monitora (scripts/ssh-monitor.mjs, GET /events).
//
// Monitor odpowiada 200 również wtedy, gdy straci dostęp do pliku logu
// (np. ENOENT po rotacji, EACCES) — wtedy `lines` jest puste, a `error`
// zawiera opis. Pusty log i utrata źródła mają więc identyczne `lines: []`
// i rozróżnia je wyłącznie pole `error`.

export type MonitorStatus = 'zatrzymany' | 'łączenie' | 'aktywny' | 'błąd';

export type MonitorPoll = {
  /** Linie sshd do dopisania (także te zebrane przed utratą źródła). */
  lines: string[];
  /** Liczba najstarszych linii odrzuconych przez pełny bufor monitora od poprzedniej odpowiedzi. */
  dropped: number;
  /** Opis błędu odczytu pliku zgłoszony przez monitor albo null. */
  sourceError: string | null;
  /** 'aktywny' gdy źródło jest czytelne (nawet bez nowych linii), inaczej 'błąd'. */
  status: Extract<MonitorStatus, 'aktywny' | 'błąd'>;
};

export function readMonitorPayload(payload: unknown): MonitorPoll {
  const record =
    payload && typeof payload === 'object'
      ? (payload as { lines?: unknown; dropped?: unknown; error?: unknown })
      : {};
  const lines = Array.isArray(record.lines)
    ? record.lines.filter((line): line is string => typeof line === 'string')
    : [];
  const sourceError =
    typeof record.error === 'string' && record.error.trim()
      ? record.error
      : null;
  const dropped =
    typeof record.dropped === 'number' && Number.isInteger(record.dropped) && record.dropped > 0
      ? record.dropped
      : 0;
  return { lines, dropped, sourceError, status: sourceError ? 'błąd' : 'aktywny' };
}
