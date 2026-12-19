// Keep-alive while a resident template runs (#405 review).
//
// A run can take up to 60 s, during which the bus loop does not poll. A beat every 20 s refreshes
// the router's LastSeen for this client (its stale threshold is 65 s) and, being an extension
// network call, keeps the MV3 service worker from being stopped mid-run. Beat errors are ignored.
// Timers are injected so the behaviour can be tested with a fake clock.

export const RESIDENT_KEEPALIVE_MS = 20 * 1000;

// startKeepAlive calls `beat` every `intervalMs` until the returned stop() is called. A beat that
// is still running when the next tick comes is not started twice.
export function startKeepAlive({ beat, intervalMs = RESIDENT_KEEPALIVE_MS, setIntervalFn = setInterval, clearIntervalFn = clearInterval }) {
  let busy = false;
  let stopped = false;
  const timer = setIntervalFn(() => {
    if (busy || stopped) return;
    busy = true;
    Promise.resolve()
      .then(() => beat())
      .catch(() => {})
      .finally(() => {
        busy = false;
      });
  }, intervalMs);
  return () => {
    if (stopped) return;
    stopped = true;
    clearIntervalFn(timer);
  };
}

// withKeepAlive runs `task` with a keep-alive and always clears the timer, whatever the outcome.
export async function withKeepAlive(task, opts) {
  const stop = startKeepAlive(opts);
  try {
    return await task();
  } finally {
    stop();
  }
}
