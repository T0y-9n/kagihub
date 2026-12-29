// ---- Per-item sharing and its revocation ----
//
// Why spaces alone are not enough
//   `space_members` is binary (in the space or not), so a single item that should stay hidden forces
//   **splitting the whole space**. More people means more spaces, and where an item lives gets decided
//   by who should see it. That is backwards.
//
// What revocation does: this is the core of this file
//   It has **two stages**, and neither one protects on its own:
//
//     1 Make it invisible: it disappears from the recipient's vault, cannot be decrypted, and is not exported
//     2 Kill the value:    **in case it was written down, make the value itself stop working**
//
//   With only 1, a written-down copy still works; with only 2, the recipient can still see the item.
//   Stage 1 is built from **the absence of a key**, not by hiding with an `if`. What cannot be decrypted
//   cannot be exported, so exclusion from exports follows automatically.
//
// Some values cannot be changed for the person
//   A mailbox can be changed through the XServer API, but bank and government logins can only be changed
//   **by a person on the site**. For those, say honestly "Sharing is revoked. This value still works, so
//   change it now", and **keep the warning until it has been changed**. Never silently pretend it is safe.
import { dropRecipient, type WrappedItemKey } from '../../core/itemKeys'
import type { VaultSettings } from '../../core/types'
import type { VaultEntry } from '../vault/types'
import { t } from '../../i18n/translate.ts'

/** A revocation is a tombstone, not a deletion, so that "revocation wins" holds when merging. */
export interface ItemShare {
  id: string
  /** What was shared: the vault item id. */
  entryId: string
  /** Who it was shared with: the space member id. */
  memberId: string
  memberLabel: string
  createdAt: string
  createdByDeviceId: string
  /**
   * Only new records have this; it is always `use_only`.
   * A record without it is a legacy share, and `use_only` must not be filled in just to make it look like
   * one.
   */
  accessMode?: 'use_only'
  /** When it was revoked. null means the share is live. */
  revokedAt: string | null
  /**
   * Whether the value was changed after revocation.
   * `null` = not yet (**keep showing the warning**); a timestamp = the change is done.
   * Revoking alone leaves any written-down value working, so this is not finished until the field is set.
   */
  rotatedAt: string | null
}

/** How to change the value when the share is revoked. */
export type RotationRoute =
  /** Can be changed through an API (mailboxes etc.), so the vault can start the change. */
  | { kind: 'automatic', label: string }
  /** Only a person can change it on the site (banks, government etc.). **Keep the warning until it
   * changes.** */
  | { kind: 'manual', label: string }

export interface ShareState {
  shares: ItemShare[]
}

export const EMPTY_SHARE_STATE: ShareState = { shares: [] }
export const MAX_SHARES = 500

/** Warning shown to the person on revocation. **Always show it.** */
export interface RevokeWarning {
  entryId: string
  entryTitle: string
  memberLabel: string
  /** Unless the value is changed, a written-down copy keeps working. */
  headline: string
  detail: string
  route: RotationRoute
}

/**
 * Warning text for a revocation.
 *
 * **Do not stop at "they can no longer see it".** That does not convey that a written-down value still works.
 * Say what the person has to do next.
 */
export function revokeWarning(entry: VaultEntry, share: ItemShare, route: RotationRoute): RevokeWarning {
  return {
    entryId: entry.id,
    entryTitle: entry.title,
    memberLabel: share.memberLabel,
    headline: t('{memberLabel} からは見えなくなりました。ただしこの値はまだ使えます', { memberLabel: share.memberLabel }),
    detail: route.kind === 'automatic'
      ? t('共有中に控えられていた場合、値を変えるまで有効なままです。{label}で今すぐ変更できます', { label: route.label })
      : t('共有中に控えられていた場合、値を変えるまで有効なままです。{label}で変更してください。変更を記録するまで、この警告は残ります', { label: route.label }),
    route,
  }
}

export function parseShareState(settings: VaultSettings | undefined): ShareState {
  const raw = Array.isArray(settings?.itemShares) ? (settings.itemShares as unknown[]) : []
  const shares = raw.map(parseShare).filter((item): item is ItemShare => item !== null)
  return { shares }
}

export function shareSettings(state: ShareState): VaultSettings {
  return { itemShares: state.shares.slice(-MAX_SHARES) }
}

function parseShare(value: unknown): ItemShare | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null
  const v = value as Record<string, unknown>
  const str = (key: string) => (typeof v[key] === 'string' ? (v[key] as string) : null)
  const id = str('id'), entryId = str('entryId'), memberId = str('memberId')
  if (!id || !entryId || !memberId) return null
  if (v['accessMode'] !== undefined && v['accessMode'] !== 'use_only') return null
  return {
    id, entryId, memberId,
    memberLabel: str('memberLabel') ?? memberId,
    createdAt: str('createdAt') ?? '',
    createdByDeviceId: str('createdByDeviceId') ?? '',
    revokedAt: str('revokedAt'),
    rotatedAt: str('rotatedAt'),
    ...(v['accessMode'] === 'use_only' ? { accessMode: 'use_only' as const } : {}),
  }
}

/**
 * Never promote a legacy share to `use_only`. Only a share without `accessMode` is
 * `legacy_readable`.
 */
export function shareAccessClassification(share: ItemShare): 'use_only' | 'legacy_readable' {
  return share.accessMode === 'use_only' ? 'use_only' : 'legacy_readable'
}

/** Whether the person can currently see the item. */
export function isSharedWith(state: ShareState, entryId: string, memberId: string): boolean {
  return state.shares.some((s) => s.entryId === entryId && s.memberId === memberId && !s.revokedAt)
}

/** Shares an item. Adds nothing if a live share to the same person already exists. */
export function shareItem(
  state: ShareState, entry: VaultEntry, memberId: string, memberLabel: string,
  deviceId: string, now: string, id: string,
): ShareState {
  if (isSharedWith(state, entry.id, memberId)) return state
  const share: ItemShare = {
    id, entryId: entry.id, memberId, memberLabel,
    createdAt: now, createdByDeviceId: deviceId, revokedAt: null, rotatedAt: null,
    accessMode: 'use_only',
  }
  return { shares: [...state.shares, share] }
}

/**
 * Revokes a share. **Sets a tombstone instead of deleting.**
 *
 * If the record were deleted, "revocation wins" could not hold when sync merges
 * (when the other side still has the live share, a missing record cannot win).
 */
export function revokeShare(state: ShareState, shareId: string, now: string): ShareState {
  return {
    shares: state.shares.map((s) => s.id === shareId && !s.revokedAt ? { ...s, revokedAt: now } : s),
  }
}

/** Records that the value has been changed. The revocation is only finished once this is set. */
export function markRotated(state: ShareState, shareId: string, now: string): ShareState {
  return {
    shares: state.shares.map((s) => s.id === shareId && s.revokedAt && !s.rotatedAt ? { ...s, rotatedAt: now } : s),
  }
}

/**
 * **Revocations whose value has not been changed yet.**
 *
 * The screen keeps showing these as warnings. Revocation is not finished until the count is 0.
 */
export function pendingRotations(state: ShareState): ItemShare[] {
  return state.shares.filter((s) => s.revokedAt !== null && s.rotatedAt === null)
}

/**
 * Keeps only the items that may be handed to the member.
 *
 * **Exports go through this.** Items shared with a member are not included in that member's export;
 * only items that are their own come out.
 */
export function exportableForMember(
  entries: VaultEntry[], state: ShareState, memberId: string,
): VaultEntry[] {
  const shared = new Set(
    state.shares.filter((s) => s.memberId === memberId && !s.revokedAt).map((s) => s.entryId),
  )
  return entries.filter((entry) => !shared.has(entry.id))
}

/**
 * Applies the first stage of revocation **to the ledger and the keys at the same time.**
 *
 * `revokeShare` alone sets the tombstone but **leaves the key wrap**, so the recipient can still decrypt.
 * `dropRecipient` alone stops decryption, but **with no tombstone a merge brings the share back**
 * (for revocation to win, the winning side needs a record). **If each can be called alone, some day only one
 * will be.** So this is the single entry point for revocation.
 *
 * This only makes the item invisible; **a written-down value still works.**
 * The second stage is `markRotated`; until then `pendingRotations` keeps raising the warning.
 */
export function revokeShareAndKey(
  state: ShareState, keys: WrappedItemKey[], shareId: string, now: string,
): { state: ShareState, keys: WrappedItemKey[] } {
  const share = state.shares.find((s) => s.id === shareId && !s.revokedAt)
  if (!share) return { state, keys }
  return {
    state: revokeShare(state, shareId, now),
    keys: dropRecipient(keys, share.entryId, share.memberId),
  }
}
