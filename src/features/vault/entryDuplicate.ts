import type { VaultEntry } from './types'
import { t } from '../../i18n/translate.ts'

/**
 * A copy of one login to start a second account from (KeePass "Duplicate Entry", 1Password "Duplicate").
 * What describes the account is copied; every secret (the password, the TOTP secret, hidden extra
 * fields) is left empty, so the copy never reuses a password and never shares a second factor.
 * Every id is new, and each Auto-Type rule is re-pointed at the copy of its URL rule.
 */
export function duplicateEntry(source: VaultEntry, now: Date = new Date()): VaultEntry {
  if (source.kind !== 'login') throw new Error(t('複製できるのはログイン情報だけです。'))
  // What belongs to the original account alone is dropped: a pending site password change, the day its
  // password changed, when it was last used, whether it is archived, and the favorite mark the person gave that one entry.
  // Attached files belong to the original account too (recovery codes, a scanned card): not copied.
  const { siteRotation: _rotation, passwordChangedAt: _changed, lastUsedAt: _used, categoryKey: _category, attachments: _files, auditIgnore: _auditIgnore, archived: _archived, ...rest } = source
  const urlRuleIds = new Map<string, string>()
  const urlRules = source.urlRules?.map((rule) => {
    const id = crypto.randomUUID()
    urlRuleIds.set(rule.id, id)
    return { ...rule, id, ...(rule.androidCertSha256 ? { androidCertSha256: [...rule.androidCertSha256] } : {}) }
  })
  const autoTypeRules = source.autoTypeRules?.map((rule) => ({
    ...rule,
    id: crypto.randomUUID(),
    ...(rule.urlRuleId === undefined ? {} : { urlRuleId: urlRuleIds.get(rule.urlRuleId) ?? rule.urlRuleId }),
  }))
  return {
    ...rest,
    id: crypto.randomUUID(),
    title: t('{title}（コピー）', { title: source.title }),
    fields: source.fields.filter((field) => field.purpose !== 'otp-secret')
      .map((field) => ({ ...field, id: crypto.randomUUID(), value: field.sensitive ? '' : field.value })),
    ...(urlRules ? { urlRules } : {}),
    ...(autoTypeRules ? { autoTypeRules } : {}),
    ...(source.idpOrigins ? { idpOrigins: [...source.idpOrigins] } : {}),
    ...(source.searchAliases ? { searchAliases: [...source.searchAliases] } : {}),
    tags: [...source.tags],
    favorite: false,
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
  }
}
