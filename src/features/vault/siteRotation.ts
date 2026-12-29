import { generateStrongPassword } from '../security/passwordSecurity'
import type { VaultEntry } from './types'
import type { SiteRotation } from '../../core/types'
import { t } from '../../i18n/translate.ts'

// Past its update date, an item can be taken to its site up to the step just before the password changes.
// This works on any https site of a personal login item.
// Shared items are not staged: the shared document does not carry a pending value (vaultPersistence keeps it
// for the personal space only), so for them the app opens the change page and the person edits the item.

/** The https origin a site change may be run against, or null (http, credentials in the URL, unparsable). */
export function rotationSiteOrigin(url: string): string | null {
  try {
    const site = new URL(url)
    return site.protocol === 'https:' && !site.username && !site.password && site.hostname ? site.origin : null
  } catch { return null }
}

/** The well-known password change page (W3C "A Well-Known URL for Changing Passwords"). */
export function changePasswordUrl(origin: string): string {
  return origin + '/.well-known/change-password'
}

export function beginSiteRotation(entry: VaultEntry, purpose: SiteRotation['purpose']): VaultEntry {
  const origin = rotationSiteOrigin(entry.url)
  const fields = entry.fields.filter(field => field.purpose === purpose)
  if (entry.kind !== 'login' || entry.space !== 'personal' || !origin || entry.siteRotation || fields.length !== 1 || !fields[0]!.value) {
    throw new Error(t('https のサイトの個人ログイン項目と、変更する欄を確認してください。'))
  }
  const field = fields[0]!
  const next = generateStrongPassword({ length: purpose === 'password' ? 24 : 16, lowercase: true,
    uppercase: purpose === 'password', numbers: true, symbols: purpose === 'password', excludeSimilar: true })
  return { ...entry, siteRotation: { id: crypto.randomUUID(), origin, fieldId: field.id, purpose, previous: field.value, next } }
}

export function pendingSiteRotation(entry: VaultEntry, id: string): SiteRotation {
  const pending = entry.siteRotation
  if (entry.space !== 'personal' || entry.kind !== 'login' || !pending || pending.id !== id ||
    !pending.next || !pending.previous || rotationSiteOrigin(entry.url) !== pending.origin ||
    !entry.fields.some(field => field.id === pending.fieldId && field.purpose === pending.purpose && field.value === pending.previous)) {
    throw new Error(t('保留中に対象が変更されました。項目とサイトを確認してください。'))
  }
  return pending
}

/** Records that the change page was opened for this pending change; the person may then confirm it themselves. */
export function markChangePageOpened(entry: VaultEntry, id: string): VaultEntry {
  const pending = pendingSiteRotation(entry, id)
  return pending.pageOpened ? entry : { ...entry, siteRotation: { ...pending, pageOpened: true } }
}

/**
 * Settles a pending change. Taking the new value needs proof that the site accepts it: the extension's login
 * fill (loginFilled), or, where no extension can be reached, the person's own confirmation after the change
 * page was opened (personConfirmed).
 */
export function finishSiteRotation(entry: VaultEntry, id: string, outcome: 'confirmed-new' | 'confirmed-old',
  options: { personConfirmed?: boolean } = {}): VaultEntry {
  const pending = pendingSiteRotation(entry, id)
  const checked = pending.loginFilled === true || (options.personConfirmed === true && pending.pageOpened === true)
  if (outcome === 'confirmed-new' && !checked) throw new Error(t('新しい値でログインを確認してください。'))
  const resolved = { ...entry }
  delete resolved.siteRotation
  if (outcome === 'confirmed-new') {
    resolved.fields = entry.fields.map(field => field.id === pending.fieldId ? { ...field, value: pending.next } : field)
    if (pending.purpose === 'password') resolved.passwordChangedAt = new Date().toISOString()
  }
  return resolved
}
