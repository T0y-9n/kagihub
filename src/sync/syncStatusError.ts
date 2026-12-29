// Errors that report where a pairing or transfer stands rather than a failure.
// Screens branch on `status`, never on the message, because the message follows the chosen language.
export type SyncStatus = 'waiting' | 'cancelled' | 'claimed-elsewhere'

export class SyncStatusError extends Error {
  readonly status: SyncStatus

  constructor(status: SyncStatus, message: string) {
    super(message)
    this.name = 'SyncStatusError'
    this.status = status
  }
}

export function hasSyncStatus(error: unknown, status: SyncStatus): boolean {
  return error instanceof SyncStatusError && error.status === status
}
