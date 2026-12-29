export const DESKTOP_SESSION_ALARM = 'key-vault-desktop-session-state';

export function createDesktopSessionRequestGate(retryDelayMs = 10_000) {
  let pending = null;
  let retryAt = 0;
  return {
    /** The next ask goes out at once (the person has just connected the desktop). */
    reset() { retryAt = 0; },
    run(work) {
      if (pending) return pending;
      if (Date.now() < retryAt) return Promise.resolve(null);
      pending = Promise.resolve().then(work).catch(() => {
        retryAt = Date.now() + retryDelayMs;
        return null;
      }).finally(() => { pending = null; });
      return pending;
    },
  };
}
