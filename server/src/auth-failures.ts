const LIMIT = 20;
const WINDOW_MS = 60_000;

/** Counts failed authentications per client address, in memory that a sender of many addresses cannot grow. */
export class AuthFailures {
  // Kept in order of expiry: every counted failure moves its address to the end.
  private readonly entries = new Map<string, { count: number; resetAt: number }>();

  constructor(private readonly capacity = 10_000) {}

  get size(): number {
    return this.entries.size;
  }

  /** Counts one failure. Returns true, without counting, when the address already reached the limit. */
  record(address: string, now = Date.now()): boolean {
    const current = this.entries.get(address);
    const live = current !== undefined && current.resetAt > now;
    if (live && current.count >= LIMIT) return true;
    this.entries.delete(address);
    for (const [oldest, { resetAt }] of this.entries) {
      if (resetAt > now && this.entries.size < this.capacity) break;
      this.entries.delete(oldest);
    }
    this.entries.set(address, { count: (live ? current.count : 0) + 1, resetAt: now + WINDOW_MS });
    return false;
  }

  clear(address: string): void {
    this.entries.delete(address);
  }
}
