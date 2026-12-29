/**
 * Whether the desktop vault says it is open, as it last reported with the broker root token.
 *
 * `kv status` used to read only the Code:Rei signer session, which the desktop publishes after it
 * has reached the sync server and paired its own signing bridge. Right after an update that took
 * over a minute, so an open vault answered "locked" (12-06 07:54). The desktop now reports
 * open/closed the moment it changes, and every few seconds while open.
 *
 * A report is trusted only while fresh: a desktop that exits stops reporting, and its last
 * "open" must not outlive it. A stale or missing report says nothing (null).
 */
export const HOLDER_STATE_FRESH_MS = 30_000

export class VaultHolderState {
  private last: { unlocked: boolean; at: number } | null = null

  constructor(private readonly now: () => number = Date.now) {}

  report(unlocked: boolean): void {
    this.last = { unlocked, at: this.now() }
  }

  /** true or false from a fresh report; null when the desktop has not reported recently. */
  current(): boolean | null {
    if (this.last === null || this.now() - this.last.at > HOLDER_STATE_FRESH_MS) return null
    return this.last.unlocked
  }
}
