// ---- Per-item keys: "hiding" shared items by the absence of a key ----
//
// Why a ledger alone is not enough
//   `features/sharing/itemShares.ts` records who may see what, but it is only a **ledger**.
//   If the UI merely hid items based on it, removing that branch would reveal them. The vault avoids
//   this throughout: guarantees come from something being absent, not from an `if`.
//
//   The rule is that a shared key is basically not part of the recipient's export, and is of course
//   hidden too. **What cannot be decrypted cannot be exported**, so doing it with keys satisfies the
//   export rule automatically.
//
// Key hierarchy
//   The base vault has two layers (the space DEK wrapped by the user's KEK), and **everything inside
//   a space is visible**. Showing items selectively needs one more layer in between.
//
//     user KEK --wraps--> space DEK --wraps--> **item DEK** --encrypts--> item value
//                                   └─wraps--> item DEK (with the other party's key)  <- this is sharing
//
//   Sharing means also wrapping the item's DEK with the other party's key.
//   **Unsharing means discarding that wrap.** After that they cannot decrypt it. It is not a ledger branch.
//
// Unsharing does not invalidate the value
//   Discarding the wrap does not affect **a value the other party already wrote down**. Unsharing is
//   therefore two steps, and the second is changing the value itself. `rotatedAt` in `itemShares.ts`
//   tracks that. **This file handles only the first step.**
import { fromBase64Url, randomBytes, toBase64Url, utf8 } from './encoding'
import { VaultCryptoError } from './crypto'

/** An item key wrapped for one recipient. */
export interface WrappedItemKey {
  entryId: string
  /** Who the wrap is for: a space member id, or `owner` for the user themselves. */
  recipientId: string
  algorithm: 'AES-GCM'
  iv: string
  ciphertext: string
}

/** The owner's own wrap. It remains even after every share is removed. */
export const OWNER_RECIPIENT = 'owner'

export function generateItemDek(): Uint8Array {
  return randomBytes(32)
}

function assert32(key: Uint8Array, label: string): void {
  if (key.length !== 32) throw new Error(`${label} must be 32 bytes`)
}

async function importAesKey(key: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  assert32(key, 'AES key')
  return crypto.subtle.importKey('raw', key as BufferSource, { name: 'AES-GCM' }, false, usages)
}

/**
 * Context bound to a wrap. **Includes the item id and the recipient id.**
 *
 * Without it, one item's wrap could be reused as another's
 * (same wrapping key, so decryption would succeed). With it in the AAD, **a mix-up is a decryption
 * failure**: the cipher rejects it, not a branch.
 */
function itemKeyAad(vaultId: string, entryId: string, recipientId: string): Uint8Array {
  return utf8(`1\0${vaultId}\0item-key\0${entryId}\0${recipientId}`)
}

/**
 * Wrap an item key for one recipient.
 *
 * `wrappingKey` is a key the recipient holds (such as the space DEK). **We only wrap with a key that
 * recipient can decrypt with**, so creating the wrap is itself the statement "they may see this".
 */
export async function wrapItemKey(
  itemDek: Uint8Array,
  wrappingKey: Uint8Array,
  entryId: string,
  recipientId: string,
  vaultId: string,
): Promise<WrappedItemKey> {
  assert32(itemDek, 'Item DEK')
  const iv = randomBytes(12)
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv as BufferSource,
      additionalData: itemKeyAad(vaultId, entryId, recipientId) as BufferSource,
    },
    await importAesKey(wrappingKey, ['encrypt']),
    itemDek as BufferSource,
  ))
  return { entryId, recipientId, algorithm: 'AES-GCM', iv: toBase64Url(iv), ciphertext: toBase64Url(ciphertext) }
}

export async function unwrapItemKey(
  wrapped: WrappedItemKey,
  wrappingKey: Uint8Array,
  vaultId: string,
): Promise<Uint8Array> {
  try {
    if (wrapped.algorithm !== 'AES-GCM') throw new Error('Unsupported algorithm')
    const result = new Uint8Array(await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: fromBase64Url(wrapped.iv) as BufferSource,
        additionalData: itemKeyAad(vaultId, wrapped.entryId, wrapped.recipientId) as BufferSource,
      },
      await importAesKey(wrappingKey, ['decrypt']),
      fromBase64Url(wrapped.ciphertext) as BufferSource,
    ))
    assert32(result, 'Unwrapped Item DEK')
    return result
  } catch {
    throw new VaultCryptoError()
  }
}

/**
 * Unshare: **discard the wrap.**
 *
 * Instead of flipping a flag in a ledger, delete the wrap made for that recipient. From then on they
 * **cannot derive the key**, even with the same ciphertext.
 *
 * The owner's wrap (`OWNER_RECIPIENT`) is never dropped, or owners could not open their own items.
 */
export function dropRecipient(keys: WrappedItemKey[], entryId: string, recipientId: string): WrappedItemKey[] {
  if (recipientId === OWNER_RECIPIENT) return keys
  return keys.filter((k) => !(k.entryId === entryId && k.recipientId === recipientId))
}

/** Whether the recipient can open the item. **Decided solely by whether a wrap exists.** */
export function canDecrypt(keys: WrappedItemKey[], entryId: string, recipientId: string): boolean {
  return keys.some((k) => k.entryId === entryId && k.recipientId === recipientId)
}

/**
 * Ids of the items the recipient can open.
 *
 * **Export goes through this.** What cannot be decrypted cannot be exported, so
 * "shared items are not included in the recipient's export" is satisfied here automatically.
 */
export function decryptableEntryIds(keys: WrappedItemKey[], recipientId: string): Set<string> {
  return new Set(keys.filter((k) => k.recipientId === recipientId).map((k) => k.entryId))
}

/**
 * With `use_only`, no item DEK is created for the recipient.
 * `wrapItemKey` only applies to the owner's wrap and to wraps of older `legacy_readable` shares.
 */
export async function wrapItemKeyForAccessMode(
  itemDek: Uint8Array,
  wrappingKey: Uint8Array,
  entryId: string,
  recipientId: string,
  vaultId: string,
  accessMode: 'use_only' | 'legacy_readable',
): Promise<WrappedItemKey | null> {
  if (accessMode === 'use_only' && recipientId !== OWNER_RECIPIENT) return null
  return wrapItemKey(itemDek, wrappingKey, entryId, recipientId, vaultId)
}

/** Whether there is an item DEK for a recipient. The owner's wrap does not count. */
export function hasRecipientItemDek(
  keys: WrappedItemKey[],
  entryId: string,
  recipientId: string,
): boolean {
  if (recipientId === OWNER_RECIPIENT) return false
  return canDecrypt(keys, entryId, recipientId)
}
