import type { AutoTypeRule, CredentialField as CoreCredentialField, FieldPurpose, UrlRule, VaultEntryVersion } from '../../core'
import { isFillOnlySecretField } from './fillOnly'
import { ITEM_KIND_SPECS, kindLabel } from './itemKinds'
import type { VaultEntry } from './types'
import { t } from '../../i18n/translate.ts'

export type EntryHistoryChangeKind = 'added' | 'removed' | 'changed' | 'reordered'

export interface EntryHistoryChange {
  id: string
  label: string
  kind: EntryHistoryChangeKind
  secret: boolean
  before?: string
  after?: string
}

export interface EntryHistoryDiffOptions {
  /** Secret values are absent unless the UI explicitly reveals this exact row. */
  revealSecretIds?: ReadonlySet<string>
}

function visibleValue(value: string | undefined): string | undefined {
  return value === undefined || value === '' ? undefined : value
}

function changedKind(before: string | undefined, after: string | undefined): EntryHistoryChangeKind | null {
  if (before === after) return null
  if (before === undefined || before === '') return 'added'
  if (after === undefined || after === '') return 'removed'
  return 'changed'
}

function addScalar(changes: EntryHistoryChange[], id: string, label: string, beforeValue: string | undefined,
  afterValue: string | undefined, secret: boolean, options: EntryHistoryDiffOptions) {
  const before = visibleValue(beforeValue)
  const after = visibleValue(afterValue)
  const kind = changedKind(before, after)
  if (!kind) return
  const reveal = !secret || options.revealSecretIds?.has(id)
  changes.push({ id, label, kind, secret, ...(reveal && before !== undefined ? { before } : {}),
    ...(reveal && after !== undefined ? { after } : {}) })
}

function listKey(values: readonly string[]): string {
  return JSON.stringify([...values].sort((left, right) => left.localeCompare(right, 'ja')))
}

function addList(changes: EntryHistoryChange[], id: string, label: string, before: readonly string[], after: readonly string[]) {
  if (JSON.stringify(before) === JSON.stringify(after)) return
  const kind: EntryHistoryChangeKind = before.length === 0 ? 'added' : after.length === 0 ? 'removed'
    : listKey(before) === listKey(after) ? 'reordered' : 'changed'
  changes.push({ id, label, kind, secret: false,
    ...(before.length ? { before: before.join('\n') } : {}), ...(after.length ? { after: after.join('\n') } : {}) })
}

function currentUrls(entry: VaultEntry): UrlRule[] {
  if (entry.urlRules) return entry.urlRules
  return entry.url ? [{ id: 'primary', url: entry.url, mode: 'exact' }] : []
}

function urlText(rule: UrlRule): string {
  return rule.mode === 'exact' ? rule.url : `${rule.url} [${rule.mode}]`
}

function autoTypeText(rule: AutoTypeRule, urls: readonly UrlRule[]): string {
  const url = urls.find((candidate) => candidate.id === rule.urlRuleId)?.url ?? rule.urlRuleId
  return `${rule.sequence} / ${url} / ${rule.enabled ? t('有効') : t('無効')}`
}

export function entryHistoryFieldIsSecret(field: CoreCredentialField): boolean {
  return isFillOnlySecretField(field)
}

function fieldPurposeLabel(purpose: FieldPurpose): string {
  const common: Partial<Record<FieldPurpose, string>> = {
    username: t('ログインID'), password: t('パスワード'), email: t('メールアドレス'), 'account-id': t('会員番号'), tenant: t('組織'),
    'otp-secret': t('ワンタイムの種'), text: t('通常の文字'), secret: t('秘密の文字'),
    'expiry-notice-days': t('期限の知らせ'), 'env-registration': t('環境変数の登録先'),
  }
  if (common[purpose]) return common[purpose]!
  for (const spec of Object.values(ITEM_KIND_SPECS)) {
    const field = spec.fields.find((candidate) => candidate.purpose === purpose)
    if (field) return `${t(spec.label)} / ${t(field.label)}`
  }
  return t('その他')
}

function fieldPair(before: CoreCredentialField, after: CoreCredentialField, changes: EntryHistoryChange[], options: EntryHistoryDiffOptions) {
  const id = `field:${before.id}`
  const label = after.label || before.label
  const secret = entryHistoryFieldIsSecret(before) || entryHistoryFieldIsSecret(after)
  addScalar(changes, `${id}:value`, label, before.value, after.value, secret, options)
  addScalar(changes, `${id}:label`, t('欄名'), before.label, after.label, false, options)
  if (before.purpose !== after.purpose) changes.push({ id: `${id}:purpose`, label: t('{label}の用途', { label: t(label) }), kind: 'changed', secret: false,
    before: fieldPurposeLabel(before.purpose), after: fieldPurposeLabel(after.purpose) })
  addScalar(changes, `${id}:sensitive`, t('{label}の秘密扱い', { label: t(label) }), before.sensitive ? t('伏せる') : t('伏せない'),
    after.sensitive ? t('伏せる') : t('伏せない'), false, options)
  addScalar(changes, `${id}:autofill`, t('{label}の自動入力', { label: t(label) }), before.autofill ? t('使う') : t('使わない'),
    after.autofill ? t('使う') : t('使わない'), false, options)
}

function addFields(changes: EntryHistoryChange[], before: readonly CoreCredentialField[], after: readonly CoreCredentialField[], options: EntryHistoryDiffOptions) {
  const unused = new Set(after.map((_, index) => index))
  for (const oldField of before) {
    const index = after.findIndex((field, candidate) => unused.has(candidate) && field.id === oldField.id)
    if (index < 0) {
      addScalar(changes, `field:${oldField.id}`, oldField.label, oldField.value || oldField.label, undefined,
        entryHistoryFieldIsSecret(oldField), options)
      continue
    }
    unused.delete(index)
    fieldPair(oldField, after[index]!, changes, options)
  }
  for (const index of unused) {
    const field = after[index]!
    addScalar(changes, `field:${field.id}`, field.label, undefined, field.value || field.label, entryHistoryFieldIsSecret(field), options)
  }
}

function optionalExpiry(entry: object): string | undefined {
  if (!('expiresAt' in entry)) return undefined
  return typeof entry.expiresAt === 'string' ? entry.expiresAt : undefined
}

/** Compare one encrypted historical version with the active view. Secret values are omitted by default. */
export function entryHistoryDiff(version: VaultEntryVersion, current: VaultEntry, options: EntryHistoryDiffOptions = {}): EntryHistoryChange[] {
  const before = version.snapshot
  const changes: EntryHistoryChange[] = []
  addScalar(changes, 'title', t('項目名'), before.title, current.title, false, options)
  addScalar(changes, 'kind', t('種類'), kindLabel(before.kind), kindLabel(current.kind), false, options)
  addList(changes, 'urls', 'URL', before.urls.map(urlText), currentUrls(current).map(urlText))
  addFields(changes, before.fields, current.fields, options)
  addScalar(changes, 'description', t('メモ'), before.description, current.description, false, options)
  addList(changes, 'tags', t('タグ'), before.tags, current.tags)
  addScalar(changes, 'icon', t('アイコン'), before.icon, current.icon, false, options)
  addList(changes, 'attachments', t('添付ファイル'), (before.attachments ?? []).map((file) => file.name),
    (current.attachments ?? []).map((file) => file.name))
  addList(changes, 'auto-type', 'Auto-Type', (before.autoTypeRules ?? []).map((rule) => autoTypeText(rule, before.urls)),
    (current.autoTypeRules ?? []).map((rule) => autoTypeText(rule, currentUrls(current))))
  addScalar(changes, 'expiry', t('期限'), optionalExpiry(before), optionalExpiry(current), false, options)
  if (before.passwordMaxAgeDays !== undefined || current.passwordMaxAgeDays !== undefined) {
    const age = (days: number | undefined) => days === undefined ? undefined : days === 0 ? t('期限なし') : t('{days}日', { days })
    addScalar(changes, 'password-max-age', t('パスワードの更新期限'), age(before.passwordMaxAgeDays), age(current.passwordMaxAgeDays), false, options)
  }
  return changes
}
