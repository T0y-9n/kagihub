import { describe, expect, it } from 'vitest'
import { applyPasswordCapture, classifyPasswordCapture, passwordCaptureLossNoticeAckFailureOutcome, passwordCaptureRestartLossNotice, preparePasswordCaptureLossNoticeAcknowledgement } from './passwordCapture'
import type { VaultEntry } from './types'

const SITE = 'https://login.example.test'
const NOW = Date.parse('2026-11-23T00:30:00.000Z')

describe('passwordCaptureRestartLossNotice', () => {
  it('reports the unsaved count and a clear retry step without credential values', () => {
    const message = passwordCaptureRestartLossNotice(0, 2)
    expect(message).not.toBeNull()
    expect(message).toContain('2 件')
    expect(message).toContain('保存されていません')
    expect(message).toContain('再度ログイン')
    expect(message).toContain('期限切れ')
    expect(message).toContain('サイト許可の取消')
    expect(message).toContain('送信元・タブの変更')
    expect(message).toContain('拡張の再起動')
    expect(message).not.toContain('generated-test-password')
  })

  it('does not create a notice for zero or invalid counts', () => {
    expect(passwordCaptureRestartLossNotice(0, 0)).toBeNull()
    expect(passwordCaptureRestartLossNotice(0, -1)).toBeNull()
    expect(passwordCaptureRestartLossNotice(0, 1.5)).toBeNull()
  })

  it('keeps the uncertain prior-session count separate from definitely unsaved locked candidates', () => {
    const message = passwordCaptureRestartLossNotice(3, 2)
    expect(message).not.toBeNull()
    expect(message).toContain('前の確認セッションの候補 3 件')
    expect(message).toContain('金庫へ保存済みか確認できません')
    expect(message).toContain('施錠中の保存候補 2 件')
    expect(message).toContain('金庫には保存されていません')
  })
})

describe('preparePasswordCaptureLossNoticeAcknowledgement', () => {
  it('only acknowledges the notice currently displayed for the active session and vault', () => {
    const displayed = { id: 'notice-a', sessionId: 'session-a', vaultBinding: 'A'.repeat(43) }
    const current = { id: 'notice-b', sessionId: 'session-a', vaultBinding: 'A'.repeat(43) }

    expect(preparePasswordCaptureLossNoticeAcknowledgement(displayed, current, 'session-a', 'A'.repeat(43))).toBeNull()
    expect(preparePasswordCaptureLossNoticeAcknowledgement(displayed, displayed, 'session-b', 'A'.repeat(43))).toBeNull()
    expect(preparePasswordCaptureLossNoticeAcknowledgement(displayed, displayed, 'session-a', 'B'.repeat(43))).toBeNull()
    expect(preparePasswordCaptureLossNoticeAcknowledgement(displayed, displayed, 'session-a', 'A'.repeat(43))).toEqual({
      sessionId: 'session-a', vaultBinding: 'A'.repeat(43), noticeId: 'notice-a',
    })
  })
})

describe('passwordCaptureLossNoticeAckFailureOutcome', () => {
  const latest = (id: string) => ({ id, vaultBinding: 'A'.repeat(43), discardedCount: 1, lostLockedCount: 2 })

  it('treats an absent notice after an uncertain acknowledgement as saved', () => {
    expect(passwordCaptureLossNoticeAckFailureOutcome('notice-a', null)).toEqual({ kind: 'acknowledged' })
  })

  it('keeps the same notice unconfirmed when it still exists', () => {
    expect(passwordCaptureLossNoticeAckFailureOutcome('notice-a', latest('notice-a'))).toEqual({ kind: 'still-pending' })
  })

  it('returns a replacement notice instead of claiming the old one remains', () => {
    expect(passwordCaptureLossNoticeAckFailureOutcome('notice-a', latest('notice-b')))
      .toEqual({ kind: 'replaced', notice: latest('notice-b') })
  })
})

function entry(id: string, username: string, password: string, url = SITE): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title: 'Example', description: '', environment: 'other', ownerLabel: '',
    url, fields: [
      { id: `${id}-u`, label: 'ログインID', purpose: 'username', value: username, sensitive: false, autofill: true },
      { id: `${id}-p`, label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true },
    ], tags: [], favorite: false, updatedAt: '2026-11-22T00:00:00.000Z', space: 'personal',
  }
}

function candidate(overrides: Record<string, unknown> = {}) {
  return {
    id: 'candidate-1', origin: SITE, tabId: 17, documentId: 'document-1', username: 'user-1',
    password: 'generated-test-password', passwordKind: 'current',
    capturedAt: NOW - 1000, expiresAt: NOW + 60_000, ...overrides,
  }
}

describe('classifyPasswordCapture', () => {
  it('identifies an exact saved credential without returning its password', async () => {
    const result = await classifyPasswordCapture(candidate(), [entry('saved-1', 'user-1', 'generated-test-password')], NOW)

    expect(result).toEqual({ kind: 'same-credential', entryId: 'saved-1', siteAlreadyRegistered: true })
    expect(JSON.stringify(result)).not.toContain('generated-test-password')
  })

  it('offers an update only when the exact origin and account match but the password differs', async () => {
    expect(await classifyPasswordCapture(candidate(), [entry('saved-1', 'user-1', 'old-test-password')], NOW))
      .toEqual({ kind: 'password-changed', entryId: 'saved-1', siteAlreadyRegistered: true })
  })

  it('does not guess when more than one saved item matches the site and account', async () => {
    expect(await classifyPasswordCapture(candidate(), [
      entry('saved-1', 'user-1', 'old-test-password'), entry('saved-2', 'user-1', 'other-test-password'),
    ], NOW)).toEqual({ kind: 'ambiguous', entryIds: ['saved-1', 'saved-2'], siteAlreadyRegistered: true })
  })

  it('reports an unregistered site separately from an existing site with a different account', async () => {
    expect(await classifyPasswordCapture(candidate(), [entry('saved-1', 'other-user', 'other-test-password')], NOW))
      .toEqual({ kind: 'new-account', siteAlreadyRegistered: true })
    expect(await classifyPasswordCapture(candidate(), [], NOW))
      .toEqual({ kind: 'new-site', siteAlreadyRegistered: false })
  })

  it('rejects every write decision until the user confirms the site accepted the submission', async () => {
    const same = entry('saved-same', 'user-1', 'generated-test-password')
    const changed = entry('saved-changed', 'user-1', 'old-test-password')
    const unchangedEntries = [same]
    const created = await applyPasswordCapture([], candidate(), {
      kind: 'create', title: 'Example login', space: 'personal',
    } as never, NOW)
    const marked = await applyPasswordCapture(unchangedEntries, candidate(), {
      kind: 'mark-used', entryId: same.id,
    } as never, NOW)
    const replaced = await applyPasswordCapture([changed], candidate(), {
      kind: 'replace-password', entryId: changed.id,
    } as never, NOW)

    expect(created).toBeNull()
    expect(marked).toBeNull()
    expect(replaced).toBeNull()
    expect(unchangedEntries).toEqual([same])
    expect(changed.fields.find((field) => field.purpose === 'password')?.value).toBe('old-test-password')
  })

  it('rejects expired, non-HTTPS, and overlong candidates and never matches another origin', async () => {
    expect((await classifyPasswordCapture(candidate({ expiresAt: NOW }), [], NOW)).kind).toBe('expired')
    expect(await classifyPasswordCapture(candidate({ origin: 'https://attacker.example.test' }), [entry('saved-1', 'user-1', 'generated-test-password')], NOW))
      .toEqual({ kind: 'new-site', siteAlreadyRegistered: false })
    expect((await classifyPasswordCapture(candidate({ origin: 'http://login.example.test' }), [], NOW)).kind).toBe('invalid')
    expect((await classifyPasswordCapture(candidate({ expiresAt: NOW + 11 * 60_000 }), [], NOW)).kind).toBe('invalid')
  })

  it('updates the use date without changing the edited date when the exact saved credential is confirmed', async () => {
    const original = entry('saved-1', 'user-1', 'generated-test-password')
    const result = await applyPasswordCapture([original], candidate(), { kind: 'mark-used', entryId: original.id, siteAccepted: true }, NOW)

    expect(result?.[0]).toMatchObject({ lastUsedAt: new Date(NOW).toISOString(), updatedAt: original.updatedAt })
  })

  it('replaces a changed password only for the selected matching site and account', async () => {
    const original = entry('saved-1', 'user-1', 'old-test-password')
    const result = await applyPasswordCapture([original], candidate(), { kind: 'replace-password', entryId: original.id, siteAccepted: true }, NOW)

    expect(result?.[0]?.fields.find((field) => field.purpose === 'password')?.value).toBe('generated-test-password')
    expect(result?.[0]).toMatchObject({ lastUsedAt: new Date(NOW).toISOString(), updatedAt: new Date(NOW).toISOString(), passwordChangedAt: new Date(NOW).toISOString() })
  })

  it('creates a login item only after an explicit new-site or new-account choice', async () => {
    const result = await applyPasswordCapture([], candidate(), { kind: 'create', title: 'Example login', space: 'personal', siteAccepted: true }, NOW)

    expect(result).toHaveLength(1)
    expect(result?.[0]).toMatchObject({ title: 'Example login', url: SITE, kind: 'login', space: 'personal', lastUsedAt: new Date(NOW).toISOString() })
    expect(result?.[0]?.fields.map((field) => field.value)).toEqual(['user-1', 'generated-test-password'])
  })
})
