// Zatrzymuje proces scripts/ssh-monitor.mjs sygnałem SIGINT (obsługiwanym
// przez monitor: server.close → process.exit(0)) i czeka na jego koniec.
// Czyste wyjście jest potrzebne, żeby V8 zapisał pokrycie monitora do
// NODE_V8_COVERAGE — po SIGTERM/SIGKILL monitor znikałby z raportu coverage.
export function stopMonitor(child, timeoutMs = 5000) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
    child.kill('SIGINT');
  });
}
