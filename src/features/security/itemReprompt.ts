import { unwrapSpaceKey, type VaultEnvelope } from '../../core'
import { VaultExportAuthenticationError, verifyVaultExportCredential } from '../export/vaultExport'
import type { VaultEntry } from '../vault/types'

/**
 * Item re-prompt (Bitwarden's Master password re-prompt, 1Password's item protection): a marked item asks
 * for the vault passphrase with the key file, or Windows Hello on this device, before its secrets are shown,
 * copied, typed or handed to the browser extension. A pass holds for one item for five minutes and is
 * forgotten when the vault locks. The check reuses the export re-authentication (Argon2id, key file,
 * Envelope) and the Windows Hello unlock record; it adds no new secret and stores nothing.
 */
export const REPROMPT_GRACE_MS = 5 * 60 * 1000

export function needsReprompt(entry: Pick<VaultEntry, 'kind' | 'reprompt'>): boolean {
  return entry.kind !== 'group' && entry.reprompt === true
}

function grantKey(entry: Pick<VaultEntry, 'space' | 'id'>): string {
  // The same id may exist in both spaces; a pass for one never opens the other.
  return `${entry.space}\u0000${entry.id}`
}

/** Passes given in this unlock. Kept in memory only; `clear()` is called when the vault locks. */
export class RepromptGrants {
  private readonly until = new Map<string, number>()
  private readonly now: () => number

  constructor(now: () => number = Date.now) {
    this.now = now
  }

  /** True when the item needs no check, or was checked less than five minutes ago. */
  isConfirmed(entry: Pick<VaultEntry, 'kind' | 'reprompt' | 'space' | 'id'>): boolean {
    if (!needsReprompt(entry)) return true
    const until = this.until.get(grantKey(entry))
    return until !== undefined && this.now() < until
  }

  grant(entry: Pick<VaultEntry, 'space' | 'id'>): void {
    this.until.set(grantKey(entry), this.now() + REPROMPT_GRACE_MS)
  }

  clear(): void {
    this.until.clear()
  }

  /** Drops the passes that ran out; true when one was dropped. */
  prune(): boolean {
    const now = this.now()
    let dropped = false
    for (const [key, until] of this.until) if (until <= now) { this.until.delete(key); dropped = true }
    return dropped
  }

  /** The moment the earliest live pass runs out, for a timer that re-syncs the extension. */
  nextExpiry(): number | undefined {
    let next: number | undefined
    for (const until of this.until.values()) if (next === undefined || until < next) next = until
    return next
  }
}

/**
 * The browser extension holds the values it is given for its whole session, and fills and types from them
 * without asking the app. A marked item therefore reaches it only while its pass lasts: the app re-syncs
 * when the pass runs out, and the item leaves the extension again.
 */
export function entriesForExtension<T extends Pick<VaultEntry, 'kind' | 'reprompt' | 'space' | 'id'>>(entries: readonly T[], grants: RepromptGrants): T[] {
  return entries.filter((entry) => grants.isConfirmed(entry))
}

export type RepromptQuickAction = 'username' | 'password' | 'totp' | 'site' | 'desktop-auto-type'

/** The login ID and the site address are not secrets; the password, the one-time code and typing are. */
export function quickActionNeedsReprompt(entry: Pick<VaultEntry, 'kind' | 'reprompt' | 'space' | 'id'>, action: RepromptQuickAction, grants: RepromptGrants): boolean {
  if (action === 'username' || action === 'site') return false
  return !grants.isConfirmed(entry)
}

/** The vault passphrase with the key file, checked the same way as before an export. */
export async function verifyRepromptPassphrase(passphrase: string, keyFile: unknown, envelope: VaultEnvelope, userId: string): Promise<boolean> {
  if (!passphrase || !keyFile) return false
  try {
    await verifyVaultExportCredential(passphrase, keyFile, envelope, userId)
    return true
  } catch (error) {
    if (error instanceof VaultExportAuthenticationError) return false
    throw error
  }
}

/** True when the user key (opened by Windows Hello) unwraps this person's key of the given space. */
export async function verifyUserKekForEnvelope(userKek: Uint8Array, envelope: VaultEnvelope, userId: string): Promise<boolean> {
  const wrapped = envelope.wrappedKeys.find((item) => item.recipientType === 'user' && item.recipientId === userId)
  if (!wrapped) return false
  let dek: Uint8Array | undefined
  try {
    dek = await unwrapSpaceKey(wrapped, userKek, envelope.vaultId)
    return true
  } catch {
    return false
  } finally {
    dek?.fill(0)
  }
}
