import { normalizeTotpInput } from '../../core/totp'
import type { UrlRule } from '../../core/types'
import type { ItemKind } from '../vault/itemKinds'
import type { CredentialField, ItemFieldPurpose } from '../vault/types'
import type { ImportedLogin } from './csv'
import { t } from '../../i18n/translate.ts'

// Shared row builders for the password-manager importers that have no attachments
// (NordPass, Proton Pass, Keeper, Dashlane).

export const asText = (value: unknown): string =>
  typeof value === 'string' ? value : typeof value === 'number' || typeof value === 'boolean' ? String(value) : ''
export const asRecord = (value: unknown): Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : {}
export const asArray = (value: unknown): unknown[] => Array.isArray(value) ? value : []

/** A plain field for a value the item kind has no place for. Empty values are not kept. */
export function extraField(label: string, value: string, sensitive = false): CredentialField[] {
  if (!value.trim()) return []
  return [{ id: crypto.randomUUID(), label, purpose: sensitive ? 'secret' : 'text', value, sensitive, autofill: false }]
}

/** Reads a TOTP secret or otpauth URI; a value that cannot be read stops the import, like the other importers. */
export function readTotp(value: string, name: string, account: string): string | undefined {
  if (!value.trim()) return undefined
  try { return normalizeTotpInput(value, { issuer: name, account }) }
  catch { throw new Error(t('「{value}」の確認コードを読み取れません。取り込みを中止しました。', { value: name.trim() || t('名称未設定') })) }
}

export interface LoginParts {
  name: string; urls: string[]; username: string; password: string; totp?: string; note: string
  parentId: string | null; extraFields?: CredentialField[]
}

export function loginRow(tag: string, parts: LoginParts): ImportedLogin {
  const urls = [...new Set(parts.urls.map((url) => url.trim()).filter(Boolean))]
  const urlRules: UrlRule[] = urls.map((url) => ({ id: crypto.randomUUID(), url, mode: 'host' }))
  let host = ''
  try { host = urls[0] ? new URL(urls[0]).hostname : '' } catch { host = urls[0] ?? '' }
  return {
    id: crypto.randomUUID(), name: parts.name.trim() || host || t('名称未設定'), url: urls[0] ?? '', ...(urls.length > 1 ? { urlRules } : {}),
    username: parts.username, password: parts.password, ...(parts.totp ? { totp: parts.totp } : {}),
    extraFields: parts.extraFields ?? [], note: parts.note, space: 'personal', parentId: parts.parentId, tags: [tag], favorite: false, included: true,
  }
}

export function kindRow(tag: string, kind: ItemKind, name: string, itemValues: Partial<Record<ItemFieldPurpose, string>>,
  note: string, parentId: string | null, extraFields: CredentialField[] = []): ImportedLogin {
  return { id: crypto.randomUUID(), kind, itemValues, extraFields, name: name.trim() || t('名称未設定'), url: '', username: '', password: '',
    note, space: 'personal', parentId, tags: [tag], favorite: false, included: true }
}

/** Builds the source's folders as internal group rows; the same path always gives the same folder. */
export function folderTree(rows: ImportedLogin[], tag: string) {
  const ids = new Map<string, string>()
  return (path: readonly string[]): string | null => {
    let parentId: string | null = null
    const names = path.map((name) => name.trim()).filter(Boolean)
    names.forEach((name, index) => {
      const key = JSON.stringify(names.slice(0, index + 1))
      let id = ids.get(key)
      if (!id) {
        id = crypto.randomUUID()
        ids.set(key, id)
        rows.push({ id, kind: 'group', internal: true, name, url: '', username: '', password: '', note: '', space: 'personal',
          parentId, tags: [tag], favorite: false, included: true })
      }
      parentId = id
    })
    return parentId
  }
}
