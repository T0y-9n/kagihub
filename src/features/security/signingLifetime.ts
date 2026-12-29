export const SIGNING_HOUR_OPTIONS = [4, 8, 12] as const
export type SigningHours = (typeof SIGNING_HOUR_OPTIONS)[number]
export const DEFAULT_SIGNING_HOURS: SigningHours = 8

const SIGNING_HOURS_KEY = 'key-vault:signing-hours'
export const SIGNING_HOUR_MS = 3_600_000

export function readSigningHours(storage: Pick<Storage, 'getItem'> = localStorage): SigningHours {
  const value = Number(storage.getItem(SIGNING_HOURS_KEY))
  return SIGNING_HOUR_OPTIONS.find(hours => hours === value) ?? DEFAULT_SIGNING_HOURS
}

export function saveSigningHours(hours: SigningHours, storage: Pick<Storage, 'setItem'> = localStorage): void {
  storage.setItem(SIGNING_HOURS_KEY, String(hours))
}

export interface SigningDeadline {
  wall: number
  monotonic: number
}

export interface SigningUnlock {
  binding: string
  deadline: SigningDeadline
}

export function renewSigningUnlock(previous: SigningUnlock | null, binding: string, durationMs: number,
  wall = Date.now(), monotonic = performance.now()): { unlock: SigningUnlock; reuse: boolean } {
  return {
    unlock: { binding, deadline: createSigningDeadline(durationMs, wall, monotonic) },
    reuse: previous?.binding === binding && !signingDeadlineExpired(previous.deadline, wall, monotonic),
  }
}

export function createSigningDeadline(durationMs: number, wall = Date.now(), monotonic = performance.now()): SigningDeadline {
  return { wall: wall + durationMs, monotonic: monotonic + durationMs }
}

export function signingDeadlineExpired(deadline: SigningDeadline, wall = Date.now(), monotonic = performance.now()): boolean {
  return wall >= deadline.wall || monotonic >= deadline.monotonic
}
