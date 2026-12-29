import { describe, expect, it } from 'vitest'
import {
  EMPTY_SHARE_STATE, exportableForMember, isSharedWith, markRotated, parseShareState,
  pendingRotations, revokeShare, revokeShareAndKey, revokeWarning, shareAccessClassification,
  shareItem, shareSettings,
} from './itemShares'
import {
  OWNER_RECIPIENT, canDecrypt, generateItemDek, wrapItemKey, type WrappedItemKey,
} from '../../core/itemKeys'
import { randomBytes } from '../../core/encoding'
import type { VaultEntry } from '../vault/types'

function entry(id: string, title = id): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title, description: '', environment: 'cloud',
    ownerLabel: '', url: '', fields: [], tags: [], favorite: false,
    updatedAt: '2026-09-01T00:00:00.000Z', space: 'shared',
  } as VaultEntry
}

const NOW = '2026-09-01T06:00:00.000Z'
const LATER = '2026-09-01T07:00:00.000Z'

describe('項目ごとの共有', () => {
  it('人を指定して共有し、同じ相手へ二重に作らない', () => {
    const a = shareItem(EMPTY_SHARE_STATE, entry('bank'), 'staff-1', '山田', 'dev', NOW, 's1')
    expect(isSharedWith(a, 'bank', 'staff-1')).toBe(true)
    expect(a.shares[0]?.accessMode).toBe('use_only')
    expect(shareAccessClassification(a.shares[0]!)).toBe('use_only')
    expect(isSharedWith(a, 'bank', 'staff-2')).toBe(false)
    const b = shareItem(a, entry('bank'), 'staff-1', '山田', 'dev', LATER, 's2')
    expect(b.shares).toHaveLength(1)
  })

  it('共有した項目は、その相手の書き出しに含まれない', () => {
    // Rule: a shared secret is, as a principle, never part of the recipient's export
    const entries = [entry('bank'), entry('own')]
    const state = shareItem(EMPTY_SHARE_STATE, entry('bank'), 'staff-1', '山田', 'dev', NOW, 's1')
    expect(exportableForMember(entries, state, 'staff-1').map((e) => e.id)).toEqual(['own'])
    // Someone it is not shared with cannot see it in the first place, so export exclusion does not apply
    expect(exportableForMember(entries, state, 'staff-2').map((e) => e.id)).toEqual(['bank', 'own'])
  })
})

describe('共有の解除', () => {
  const shared = shareItem(EMPTY_SHARE_STATE, entry('bank'), 'staff-1', '山田', 'dev', NOW, 's1')

  it('解除しても消さず、墓標を立てる', () => {
    // If it were deleted, "revocation wins" could not hold when sync merges
    const state = revokeShare(shared, 's1', LATER)
    expect(state.shares).toHaveLength(1)
    expect(state.shares[0]?.revokedAt).toBe(LATER)
    expect(isSharedWith(state, 'bank', 'staff-1')).toBe(false)
  })

  it('解除した項目は、その相手の書き出しから外れたままにならない (もう見えないので当然出ない)', () => {
    const state = revokeShare(shared, 's1', LATER)
    // After revocation there is no live share, so the item also leaves the export exclusion list.
    // That it cannot be seen is guaranteed by another layer (the recipient has no key).
    expect(exportableForMember([entry('bank')], state, 'staff-1').map((e) => e.id)).toEqual(['bank'])
  })

  it('値を変えるまで、解除は終わっていない', () => {
    // Rule: even if the password was written down, it must never work again once the share is revoked
    const state = revokeShare(shared, 's1', LATER)
    expect(pendingRotations(state)).toHaveLength(1)
    const done = markRotated(state, 's1', '2026-09-01T08:00:00.000Z')
    expect(pendingRotations(done)).toHaveLength(0)
  })

  it('解除の警告は「見えなくなった」で終わらせず、値がまだ使えることを言う', () => {
    const state = revokeShare(shared, 's1', LATER)
    const share = state.shares[0]!
    const warn = revokeWarning(entry('bank', '大垣共立銀行'), share, { kind: 'manual', label: '銀行のサイト' })
    expect(warn.headline).toContain('まだ使えます')
    expect(warn.detail).toContain('控えられていた場合')
    expect(warn.detail).toContain('銀行のサイト')
    expect(warn.entryTitle).toBe('大垣共立銀行')
    expect(warn.memberLabel).toBe('山田')
  })

  it('自動で変えられる相手には、その手段を出す', () => {
    const state = revokeShare(shared, 's1', LATER)
    const warn = revokeWarning(entry('mail'), state.shares[0]!, { kind: 'automatic', label: 'XServer の API' })
    expect(warn.detail).toContain('今すぐ変更できます')
  })
})

describe('保存と読み出し', () => {
  it('金庫の設定として往復する', () => {
    const state = revokeShare(
      shareItem(EMPTY_SHARE_STATE, entry('bank'), 'staff-1', '山田', 'dev', NOW, 's1'), 's1', LATER,
    )
    expect(parseShareState(shareSettings(state))).toEqual(state)
  })

  it('壊れた記録は落とし、読めるものだけ残す', () => {
    const parsed = parseShareState({
      itemShares: [
        { id: 's1', entryId: 'bank', memberId: 'staff-1' },
        { id: 's2' },              // no entryId
        'not-an-object',
        null,
      ],
    })
    expect(parsed.shares.map((s) => s.id)).toEqual(['s1'])
    expect(parsed.shares[0]?.accessMode).toBeUndefined()
    expect(shareAccessClassification(parsed.shares[0]!)).toBe('legacy_readable')
  })

  it('accessMode の無い旧 share を use_only へ書き足さない', () => {
    const parsed = parseShareState({
      itemShares: [{ id: 's1', entryId: 'bank', memberId: 'staff-1', memberLabel: '山田' }],
    })
    expect(shareAccessClassification(parsed.shares[0]!)).toBe('legacy_readable')
    expect(JSON.stringify(shareSettings(parsed))).not.toContain('use_only')
  })

  it('未知の accessMode を旧 share として受け入れない', () => {
    const parsed = parseShareState({
      itemShares: [{
        id: 's1', entryId: 'bank', memberId: 'staff-1', accessMode: 'readable',
      }],
    })
    expect(parsed.shares).toEqual([])
  })
})

describe('revokeShareAndKey', () => {
  const shared2 = shareItem(EMPTY_SHARE_STATE, entry('bank'), 'staff-1', 'YAMADA', 'dev', NOW, 's1')

  async function keysFor(): Promise<WrappedItemKey[]> {
    const dek = generateItemDek()
    return [
      await wrapItemKey(dek, randomBytes(32), 'bank', OWNER_RECIPIENT, 'v1'),
      await wrapItemKey(dek, randomBytes(32), 'bank', 'staff-1', 'v1'),
    ]
  }

  it('drops the wrapper and raises the headstone together', async () => {
    const out = revokeShareAndKey(shared2, await keysFor(), 's1', LATER)
    expect(canDecrypt(out.keys, 'bank', 'staff-1')).toBe(false)
    expect(out.state.shares[0].revokedAt).toBe(LATER)
  })

  it('keeps the owner able to open it', async () => {
    const out = revokeShareAndKey(shared2, await keysFor(), 's1', LATER)
    expect(canDecrypt(out.keys, 'bank', OWNER_RECIPIENT)).toBe(true)
  })

  it('is not finished until the value itself is rotated', async () => {
    const out = revokeShareAndKey(shared2, await keysFor(), 's1', LATER)
    expect(pendingRotations(out.state)).toHaveLength(1)
  })

  it('leaves both untouched for an unknown or already revoked share', async () => {
    const keys = await keysFor()
    const out = revokeShareAndKey(shared2, keys, 'nope', LATER)
    expect(out.state).toBe(shared2)
    expect(out.keys).toBe(keys)
    const once = revokeShareAndKey(shared2, keys, 's1', LATER)
    const twice = revokeShareAndKey(once.state, once.keys, 's1', '2026-09-02T00:00:00.000Z')
    expect(twice.state.shares[0].revokedAt).toBe(LATER)
  })
})
