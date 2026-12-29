import { describe, expect, it } from 'vitest'
import { VaultCryptoError } from './crypto'
import { randomBytes } from './encoding'
import {
  OWNER_RECIPIENT,
  canDecrypt,
  decryptableEntryIds,
  dropRecipient,
  generateItemDek,
  hasRecipientItemDek,
  unwrapItemKey,
  wrapItemKey,
  wrapItemKeyForAccessMode,
  type WrappedItemKey,
} from './itemKeys'

const VAULT = 'vault-1'

describe('項目ごとの鍵', () => {
  it('包んで開ける', async () => {
    const dek = generateItemDek()
    const memberKey = randomBytes(32)
    const wrapped = await wrapItemKey(dek, memberKey, 'entry-1', 'member-a', VAULT)
    expect(await unwrapItemKey(wrapped, memberKey, VAULT)).toEqual(dek)
  })

  it('別の鍵では開かない', async () => {
    const wrapped = await wrapItemKey(generateItemDek(), randomBytes(32), 'entry-1', 'member-a', VAULT)
    await expect(unwrapItemKey(wrapped, randomBytes(32), VAULT)).rejects.toBeInstanceOf(VaultCryptoError)
  })

  // What the AAD is for: another item's wrap, made with the same key, cannot be reused for this item.
  // Check that **the cipher rejects it**, not that a branch does.
  it('項目 id を差し替えた包みは開かない', async () => {
    const memberKey = randomBytes(32)
    const wrapped = await wrapItemKey(generateItemDek(), memberKey, 'entry-1', 'member-a', VAULT)
    const forged: WrappedItemKey = { ...wrapped, entryId: 'entry-2' }
    await expect(unwrapItemKey(forged, memberKey, VAULT)).rejects.toBeInstanceOf(VaultCryptoError)
  })

  it('相手 id を差し替えた包みは開かない', async () => {
    const memberKey = randomBytes(32)
    const wrapped = await wrapItemKey(generateItemDek(), memberKey, 'entry-1', 'member-a', VAULT)
    const forged: WrappedItemKey = { ...wrapped, recipientId: 'member-b' }
    await expect(unwrapItemKey(forged, memberKey, VAULT)).rejects.toBeInstanceOf(VaultCryptoError)
  })

  it('別の金庫では開かない', async () => {
    const memberKey = randomBytes(32)
    const wrapped = await wrapItemKey(generateItemDek(), memberKey, 'entry-1', 'member-a', VAULT)
    await expect(unwrapItemKey(wrapped, memberKey, 'vault-2')).rejects.toBeInstanceOf(VaultCryptoError)
  })
})

describe('解除は包みを捨てることである', () => {
  async function shared(): Promise<WrappedItemKey[]> {
    const dek = generateItemDek()
    return [
      await wrapItemKey(dek, randomBytes(32), 'entry-1', OWNER_RECIPIENT, VAULT),
      await wrapItemKey(dek, randomBytes(32), 'entry-1', 'member-a', VAULT),
      await wrapItemKey(generateItemDek(), randomBytes(32), 'entry-2', 'member-a', VAULT),
    ]
  }

  it('解除した相手の包みが無くなる', async () => {
    const keys = await shared()
    expect(canDecrypt(keys, 'entry-1', 'member-a')).toBe(true)
    const after = dropRecipient(keys, 'entry-1', 'member-a')
    expect(canDecrypt(after, 'entry-1', 'member-a')).toBe(false)
  })

  it('解除しても、その相手の別の項目は開ける', async () => {
    const after = dropRecipient(await shared(), 'entry-1', 'member-a')
    expect(canDecrypt(after, 'entry-2', 'member-a')).toBe(true)
  })

  it('解除しても、持ち主は開ける', async () => {
    const after = dropRecipient(await shared(), 'entry-1', 'member-a')
    expect(canDecrypt(after, 'entry-1', OWNER_RECIPIENT)).toBe(true)
  })

  // Dropping the owner's wrap would lock owners out of their own vault. Unsharing must never do that.
  it('持ち主の包みは落とせない', async () => {
    const keys = await shared()
    expect(dropRecipient(keys, 'entry-1', OWNER_RECIPIENT)).toEqual(keys)
  })
})

describe('書き出しは復号できるものだけになる', () => {
  it('解除した項目は、その相手の書き出しから消える', async () => {
    const dek = generateItemDek()
    const keys = [
      await wrapItemKey(dek, randomBytes(32), 'entry-1', 'member-a', VAULT),
      await wrapItemKey(generateItemDek(), randomBytes(32), 'entry-2', 'member-a', VAULT),
    ]
    expect(decryptableEntryIds(keys, 'member-a')).toEqual(new Set(['entry-1', 'entry-2']))
    const after = dropRecipient(keys, 'entry-1', 'member-a')
    expect(decryptableEntryIds(after, 'member-a')).toEqual(new Set(['entry-2']))
  })

  it('共有されていない相手には何も出ない', async () => {
    const keys = [await wrapItemKey(generateItemDek(), randomBytes(32), 'entry-1', 'member-a', VAULT)]
    expect(decryptableEntryIds(keys, 'member-b').size).toBe(0)
  })
})

describe('use_only は相手用の項目 DEK を作らない', () => {
  it('wrapItemKeyForAccessMode returns null for a use_only recipient', async () => {
    const wrapped = await wrapItemKeyForAccessMode(
      generateItemDek(), randomBytes(32), 'entry-1', 'member-a', VAULT, 'use_only',
    )
    expect(wrapped).toBeNull()
  })

  it('still wraps the owner under use_only', async () => {
    const dek = generateItemDek()
    const wrapped = await wrapItemKeyForAccessMode(
      dek, randomBytes(32), 'entry-1', OWNER_RECIPIENT, VAULT, 'use_only',
    )
    expect(wrapped).not.toBeNull()
    expect(hasRecipientItemDek(wrapped ? [wrapped] : [], 'entry-1', 'member-a')).toBe(false)
  })

  it('still wraps a legacy_readable recipient', async () => {
    const wrapped = await wrapItemKeyForAccessMode(
      generateItemDek(), randomBytes(32), 'entry-1', 'member-a', VAULT, 'legacy_readable',
    )
    expect(wrapped?.recipientId).toBe('member-a')
    expect(hasRecipientItemDek(wrapped ? [wrapped] : [], 'entry-1', 'member-a')).toBe(true)
  })
})
