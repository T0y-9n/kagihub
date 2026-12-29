import type { CredentialField, VaultEntryVersion } from '../../core/types'
import type { VaultEntry } from './types'
import { tKey } from '../../i18n/translate.ts'

/**
 * "Fill only" shared items (Bitwarden's hidden passwords, 1Password's "allow viewing" off).
 *
 * The mark sits in the item inside the encrypted shared document, so it reaches every device by sync.
 * A member who cannot write the shared space may still have the browser extension fill the item in,
 * but the app never puts its secret values on screen or into a copy: the lists handed to screens,
 * exports, history and quick access are built by `fillOnlyViewEntries`, with those values emptied.
 * The device still decrypts the values (the extension needs them), so this hides them from the screen
 * and from copies; it does not stop someone who opens the developer tools.
 */

/** Purposes that hold a secret even when the field's own "sensitive" box was unticked. The one list: history and print use it too. */
const SECRET_PURPOSES: ReadonlySet<string> = new Set([
  'password', 'otp-secret', 'secret', 'card-number', 'card-cvc', 'card-pin', 'id-number', 'license-key',
  'bank-account-number', 'bank-pin', 'wifi-password', 'server-password', 'env-value', 'ssh-private-key', 'passkey-private-key',
  'certificate-password',
])

/** The words under the mark in the edit dialog and next to the hidden fields. */
export const FILL_ONLY_NOTICE = tKey('画面と写しから隠す。技術的に完全に防ぐ物ではない')

export function isFillOnly(entry: Pick<VaultEntry, 'space' | 'kind' | 'fillOnly'>): boolean {
  return entry.space === 'shared' && entry.kind !== 'group' && entry.fillOnly === true
}

/** Whether this member must not see the item's secret values. Writers (Owner, manager) always see them. */
export function hidesFillOnlySecrets(entry: Pick<VaultEntry, 'space' | 'kind' | 'fillOnly'>, canWriteShared: boolean): boolean {
  return !canWriteShared && isFillOnly(entry)
}

/** A field whose value is a secret: a fill-only item keeps it off the screen, and history and print mask it. */
export function isFillOnlySecretField(field: Pick<CredentialField, 'purpose' | 'sensitive'>): boolean {
  return field.sensitive || SECRET_PURPOSES.has(field.purpose)
}

function emptiedFields(fields: readonly CredentialField[]): CredentialField[] {
  return fields.map(field => isFillOnlySecretField(field) ? { ...field, value: '' } : field)
}

/** The item as a member who may only fill it sees it: secrets emptied, a pending site change left out. */
export function withoutFillOnlySecrets(entry: VaultEntry): VaultEntry {
  const { siteRotation: _pending, ...rest } = entry
  return { ...rest, fields: emptiedFields(entry.fields) }
}

/**
 * The list for screens, copies and exports. Writers get the same array back; for other members each
 * fill-only item is replaced by its emptied view and every other item is the same object as before.
 */
export function fillOnlyViewEntries<T extends VaultEntry>(entries: T[], canWriteShared: boolean): T[] {
  if (canWriteShared || !entries.some(entry => isFillOnly(entry))) return entries
  return entries.map(entry => isFillOnly(entry) ? withoutFillOnlySecrets(entry) as T : entry)
}

/** The history window's content: when the item is hidden now, every older version is emptied too. */
export function fillOnlyHistoryView(current: VaultEntry, versions: VaultEntryVersion[], canWriteShared: boolean):
  { current: VaultEntry; versions: VaultEntryVersion[] } {
  if (!hidesFillOnlySecrets(current, canWriteShared)) return { current, versions }
  return {
    current: withoutFillOnlySecrets(current),
    versions: versions.map(version => {
      const { siteRotation: _pending, ...snapshot } = version.snapshot as VaultEntryVersion['snapshot'] & { siteRotation?: unknown }
      return { ...version, snapshot: { ...snapshot, fields: emptiedFields(version.snapshot.fields) } }
    }),
  }
}

/**
 * True when a save by a member who cannot write would carry a fill-only item out of the shared space
 * (its values would then sit in the personal space, where that member sees everything).
 */
export function movesFillOnlyOutOfShared(before: readonly VaultEntry[], next: readonly VaultEntry[], canWriteShared: boolean): boolean {
  if (canWriteShared) return false
  const hidden = new Set(before.filter(entry => isFillOnly(entry)).map(entry => entry.id))
  return hidden.size > 0 && next.some(entry => entry.space !== 'shared' && hidden.has(entry.id))
}

/** Desktop Auto-Type may type into any window (a text editor shows the value), so it skips hidden items. */
export function entriesForDesktopAutoType<T extends VaultEntry>(entries: readonly T[], canWriteShared: boolean): T[] {
  return canWriteShared ? [...entries] : entries.filter(entry => !isFillOnly(entry))
}

/** A paired desktop app is shown the value it receives, so it gets the same list as desktop Auto-Type. */
export const entriesForAppHandoff = entriesForDesktopAutoType
