// What this device remembers about looking for a newer public version. Nothing here is secret or synced.

export const RELEASE_NOTICE_STORAGE_KEY = 'key-vault.release-notice.v1'
export const RELEASE_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000

export interface ReleaseNoticeState {
  auto: boolean
  checkedAt: number | null
  /** The version of the app that made the check. After an update the stored answer no longer applies. */
  current: string | null
  latest: string | null
  /** The version whose notice was closed. */
  dismissed: string | null
}

const text = (value: unknown) => typeof value === 'string' ? value : null

/** Anything missing or broken falls back to "check automatically, nothing found yet". */
export function parseReleaseNotice(raw: string | null): ReleaseNoticeState {
  let parsed: unknown
  try { parsed = JSON.parse(raw ?? 'null') } catch { parsed = null }
  const saved = (typeof parsed === 'object' && parsed !== null ? parsed : {}) as Record<string, unknown>
  return {
    auto: saved.auto !== false,
    checkedAt: typeof saved.checkedAt === 'number' ? saved.checkedAt : null,
    current: text(saved.current),
    latest: text(saved.latest),
    dismissed: text(saved.dismissed),
  }
}

export function isReleaseCheckDue(state: ReleaseNoticeState, now: number): boolean {
  if (!state.auto) return false
  return state.checkedAt === null || now < state.checkedAt || now - state.checkedAt >= RELEASE_CHECK_INTERVAL_MS
}

/** The newer version found by this copy of the app, closed or not. */
export function knownRelease(state: ReleaseNoticeState, current: string): string | null {
  return state.current === current ? state.latest : null
}

/** The version to announce now, or null. */
export function releaseToAnnounce(state: ReleaseNoticeState, current: string): string | null {
  const latest = knownRelease(state, current)
  return state.auto && latest !== state.dismissed ? latest : null
}

export function readReleaseNotice(): ReleaseNoticeState {
  try { return parseReleaseNotice(localStorage.getItem(RELEASE_NOTICE_STORAGE_KEY)) } catch { return parseReleaseNotice(null) }
}

/** Changes the saved state and returns it. Throws when the device refuses to store it. */
export function updateReleaseNotice(change: Partial<ReleaseNoticeState>): ReleaseNoticeState {
  const next = { ...readReleaseNotice(), ...change }
  localStorage.setItem(RELEASE_NOTICE_STORAGE_KEY, JSON.stringify(next))
  return next
}
