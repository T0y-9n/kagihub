import { describe, expect, it } from 'vitest'
import { isReleaseCheckDue, parseReleaseNotice, releaseToAnnounce, RELEASE_CHECK_INTERVAL_MS } from './releaseNotice'

const now = Date.parse('2026-12-28T00:00:00Z')
const stored = (change: object = {}) => parseReleaseNotice(JSON.stringify({ auto: true, checkedAt: now, current: '1.0.0', latest: '1.1.0', dismissed: null, ...change }))

describe('release notice device state', () => {
  it('checks automatically when nothing, or something broken, has been saved', () => {
    for (const raw of [null, '{not json', '[]', '{"auto":"no","checkedAt":"x","latest":5}']) {
      const state = parseReleaseNotice(raw)
      expect(state).toEqual({ auto: true, checkedAt: null, current: null, latest: null, dismissed: null })
      expect(isReleaseCheckDue(state, now)).toBe(true)
    }
  })

  it('checks once a day and never while the person has turned it off', () => {
    expect(isReleaseCheckDue(stored(), now + RELEASE_CHECK_INTERVAL_MS - 1)).toBe(false)
    expect(isReleaseCheckDue(stored(), now + RELEASE_CHECK_INTERVAL_MS)).toBe(true)
    expect(isReleaseCheckDue(stored({ auto: false }), now + RELEASE_CHECK_INTERVAL_MS * 30)).toBe(false)
  })

  it('checks again when the clock was moved back past the last check', () => {
    expect(isReleaseCheckDue(stored(), now - 1)).toBe(true)
  })
})

describe('release to announce', () => {
  it('announces a found version until it is closed, and the next version again', () => {
    expect(releaseToAnnounce(stored(), '1.0.0')).toBe('1.1.0')
    expect(releaseToAnnounce(stored({ dismissed: '1.1.0' }), '1.0.0')).toBeNull()
    expect(releaseToAnnounce(stored({ dismissed: '1.1.0', latest: '1.2.0' }), '1.0.0')).toBe('1.2.0')
  })

  it('forgets a version found by an older copy of the app', () => {
    expect(releaseToAnnounce(stored(), '1.1.0')).toBeNull()
  })

  it('stays quiet when the check is off or nothing newer was found', () => {
    expect(releaseToAnnounce(stored({ auto: false }), '1.0.0')).toBeNull()
    expect(releaseToAnnounce(stored({ latest: null }), '1.0.0')).toBeNull()
  })
})
