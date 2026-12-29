import { hostOf } from '../security/siteHost'
import { planEntryDeletion } from './entryDeletion'
import { DEFAULT_TRASH_RETENTION, trashRestoreNotice, type TrashRetention } from './trashRetention'
import { entryField, type SpaceKind, type VaultEntry } from './types'
import { t } from '../../i18n/translate'

export interface DuplicateEntryGroup {
  key: string
  space: SpaceKind
  host: string
  entries: VaultEntry[]
  passwordsMatch: boolean
}

export type DuplicateEntryMergePlan =
  | { status: 'missing' | 'pending-rotation' }
  | {
    status: 'ready'; entries: VaultEntry[]; deletedCount: number; addedTags: number; addedUrls: number
    /** Fields added to the keeper: other fields, a memo or one-time code the keeper lacked, or a conflicting one kept aside. */
    addedFields: number
    filledDescription: boolean
    addedAttachments: number; addedAutoTypeRules: number
    /** Removed items whose password differs from the keeper's; each is kept as one version of the keeper's history. */
    differentPasswords: number
    /** Hand to the save so the encrypted document records these as older versions of the keeper. */
    passwordVersions: MergedPasswordVersion[]
  }

/** A password from a merged-away item, recorded as an older version of the kept item in the same save. */
export interface MergedPasswordVersion {
  entryId: string
  password: string
  updatedAt: string
}

// i18n-data: field labels written into the merged item and kept in the vault.
export const MERGED_MEMO_LABEL = 'メモ (まとめた項目から)'
// i18n-data: field label written into the merged item and kept in the vault.
export const MERGED_ONE_TIME_LABEL = 'ワンタイム (まとめた項目から)'

type ReadyDuplicateEntryMergePlan = Extract<DuplicateEntryMergePlan, { status: 'ready' }>

export function canMergeDuplicateGroup(group: DuplicateEntryGroup, canWriteShared: boolean): boolean {
  return group.space === 'personal' || canWriteShared
}

export function duplicateMergeConfirmation(
  title: string, plan: ReadyDuplicateEntryMergePlan, retention: TrashRetention = DEFAULT_TRASH_RETENTION,
): string {
  const moved = [
    plan.addedTags ? t('タグ{addedTags}件', { addedTags: plan.addedTags }) : '',
    plan.addedUrls ? t('URL{addedUrls}件', { addedUrls: plan.addedUrls }) : '',
    plan.filledDescription ? t('メモ') : '',
    plan.addedFields ? t('欄{addedFields}件', { addedFields: plan.addedFields }) : '',
    plan.addedAttachments ? t('添付{addedAttachments}件', { addedAttachments: plan.addedAttachments }) : '',
    plan.addedAutoTypeRules ? t('Auto-Type{addedAutoTypeRules}件', { addedAutoTypeRules: plan.addedAutoTypeRules }) : '',
  ].filter(Boolean).join(t('・'))
  const metadata = moved ? t('残す項目へ{moved}を寄せます。', { moved }) : t('消す項目だけが持つものはありません。')
  // Put the password note first: it is the one consequence that can lock a person out of a site.
  const passwordWarning = plan.differentPasswords
    ? t('パスワードが違う項目が{differentPasswords}件あります。消す項目のパスワードは「{title}」の履歴に残します。「{title}」のパスワードで今ログインできるかを確かめてから進めてください。\n\n', { differentPasswords: plan.differentPasswords, title })
    : ''
  return t('{passwordWarning}「{title}」を残し、{deletedCount}件を削除します。\n\n{metadata}同じ種類が両方にある時は残す項目の物を使い、消す項目の物は欄として足します。{trashRestoreNotice}', { passwordWarning, title, deletedCount: plan.deletedCount, metadata, trashRestoreNotice: trashRestoreNotice(retention) })
}

function duplicateHost(url: string): string | null {
  const host = hostOf(url)
  return host?.replace(/^www\./u, '') ?? null
}

function groupKey(entry: VaultEntry, host: string, username: string): string {
  return `${entry.space}\u0000${host}\u0000${username}`
}

export function findDuplicateEntryGroups(entries: readonly VaultEntry[]): DuplicateEntryGroup[] {
  const candidates = new Map<string, { space: SpaceKind; host: string; entries: VaultEntry[] }>()
  for (const entry of entries) {
    // Archived items stay out of daily use, as in the other security checks.
    if (entry.kind !== 'login' || entry.archived) continue
    const host = duplicateHost(entry.url)
    const username = entryField(entry, 'username')
    if (!host || username.trim() === '') continue
    const key = groupKey(entry, host, username)
    const existing = candidates.get(key)
    if (existing) existing.entries.push(entry)
    else candidates.set(key, { space: entry.space, host, entries: [entry] })
  }

  return [...candidates.entries()].flatMap(([key, candidate]) => {
    if (candidate.entries.length < 2) return []
    const firstPassword = entryField(candidate.entries[0]!, 'password')
    return [{
      key,
      space: candidate.space,
      host: candidate.host,
      entries: candidate.entries,
      passwordsMatch: candidate.entries.every((entry) => entryField(entry, 'password') === firstPassword),
    }]
  })
}

function mergeTags(keeper: VaultEntry, removed: readonly VaultEntry[]): { tags: string[]; added: number } {
  const tags = [...keeper.tags]
  const seen = new Set(tags)
  let added = 0
  for (const entry of removed) {
    for (const tag of entry.tags) {
      if (seen.has(tag)) continue
      seen.add(tag)
      tags.push(tag)
      added += 1
    }
  }
  return { tags, added }
}

function mergeUrls(keeper: VaultEntry, removed: readonly VaultEntry[]): { urlRules?: VaultEntry['urlRules']; added: number } {
  type UrlRule = NonNullable<VaultEntry['urlRules']>[number]
  const existing = keeper.urlRules?.map((rule) => ({ ...rule })) ?? []
  const seen = new Set([keeper.url, ...existing.map((rule) => rule.url)].filter(Boolean))
  const additions: Array<Omit<UrlRule, 'id'>> = []
  const add = (candidate: Omit<UrlRule, 'id'>) => {
    if (!candidate.url || seen.has(candidate.url)) return
    seen.add(candidate.url)
    additions.push(candidate)
  }
  for (const entry of removed) {
    const rules = entry.urlRules ?? []
    const mainRules = rules.filter((rule) => rule.url === entry.url)
    for (const rule of mainRules) {
      const { id: _id, ...candidate } = rule
      add(candidate)
    }
    if (mainRules.length === 0) add({ url: entry.url, mode: 'exact' })
    for (const rule of rules) {
      if (rule.url === entry.url) continue
      const { id: _id, ...candidate } = rule
      add(candidate)
    }
  }
  if (additions.length === 0) return { ...(keeper.urlRules ? { urlRules: existing } : {}), added: 0 }
  if (existing.length === 0 && keeper.url) existing.push({ id: crypto.randomUUID(), url: keeper.url, mode: 'exact' })
  existing.push(...additions.map((candidate) => ({ id: crypto.randomUUID(), ...candidate })))
  return { urlRules: existing, added: additions.length }
}

type CredentialField = VaultEntry['fields'][number]
/** Fields that identify the login itself; the keeper's value always wins and nothing is set aside for them. */
const IDENTITY_PURPOSES = new Set<CredentialField['purpose']>(['username', 'password'])

function sameField(left: CredentialField, right: CredentialField): boolean {
  return left.purpose === right.purpose && left.label === right.label && left.value === right.value
}

/**
 * Bring over the memo, one-time code and other fields only the removed items hold.
 * When both sides have a memo or a one-time code, the keeper's stays in place and the
 * removed one is kept aside as an ordinary field so nothing is lost.
 */
function mergeFields(keeper: VaultEntry, removed: readonly VaultEntry[]): { fields: CredentialField[]; description: string; added: number; filledDescription: boolean } {
  const fields = keeper.fields.map((field) => ({ ...field }))
  let description = keeper.description
  let filledDescription = false
  let added = 0
  const push = (field: CredentialField) => {
    if (fields.some((existing) => sameField(existing, field))) return
    fields.push(field)
    added += 1
  }
  for (const entry of removed) {
    const memo = entry.description
    if (memo.trim() !== '' && memo !== description) {
      if (description.trim() === '') { description = memo; filledDescription = true }
      else push({ id: crypto.randomUUID(), label: MERGED_MEMO_LABEL, purpose: 'text', value: memo, sensitive: false, autofill: false })
    }
    for (const field of entry.fields) {
      if (IDENTITY_PURPOSES.has(field.purpose) || field.value === '') continue
      const { templateFieldId: _templateFieldId, ...copy } = field
      if (field.purpose === 'otp-secret') {
        const current = fields.find((candidate) => candidate.purpose === 'otp-secret' && candidate.value !== '')
        if (current?.value === field.value) continue
        if (current) {
          push({ id: crypto.randomUUID(), label: MERGED_ONE_TIME_LABEL, purpose: 'secret', value: field.value, sensitive: true, autofill: false })
          continue
        }
      }
      push({ ...copy, id: crypto.randomUUID() })
    }
  }
  return { fields, description, added, filledDescription }
}

function mergeAttachments(keeper: VaultEntry, removed: readonly VaultEntry[]): { attachments?: VaultEntry['attachments']; added: number } {
  const attachments = keeper.attachments?.map((item) => ({ ...item })) ?? []
  // Content is stored once per space by its hash, so the same file attached twice is one file.
  const seen = new Set(attachments.map((item) => item.sha256))
  let added = 0
  for (const entry of removed) {
    for (const item of entry.attachments ?? []) {
      if (seen.has(item.sha256)) continue
      seen.add(item.sha256)
      attachments.push({ ...item, id: crypto.randomUUID() })
      added += 1
    }
  }
  return { ...(keeper.attachments || added ? { attachments } : {}), added }
}

/** Re-bind the removed items' Auto-Type rules to the keeper's URL rule with the same address. */
function mergeAutoTypeRules(
  keeper: VaultEntry, removed: readonly VaultEntry[], urlRules: VaultEntry['urlRules'],
): { autoTypeRules?: VaultEntry['autoTypeRules']; urlRules: VaultEntry['urlRules']; added: number } {
  const rules = keeper.autoTypeRules?.map((rule) => ({ ...rule })) ?? []
  let nextUrlRules = urlRules?.map((rule) => ({ ...rule }))
  const ruleFor = (url: string): string => {
    const existing = nextUrlRules?.find((rule) => rule.url === url)
    if (existing) return existing.id
    nextUrlRules = nextUrlRules ?? (keeper.url && keeper.url !== url ? [{ id: crypto.randomUUID(), url: keeper.url, mode: 'exact' as const }] : [])
    const created = { id: crypto.randomUUID(), url, mode: 'exact' as const }
    nextUrlRules.push(created)
    return created.id
  }
  let added = 0
  for (const entry of removed) {
    for (const rule of entry.autoTypeRules ?? []) {
      const { id: _id, urlRuleId, ...rest } = rule
      const url = urlRuleId ? entry.urlRules?.find((candidate) => candidate.id === urlRuleId)?.url ?? '' : ''
      // A browser-only rule whose URL rule is gone has nothing left to point at.
      if (urlRuleId && !url && !rule.windowTitle) continue
      const boundId = url ? ruleFor(url) : undefined
      const candidate = { ...rest, ...(boundId ? { urlRuleId: boundId } : {}) }
      if (rules.some((existing) => existing.urlRuleId === candidate.urlRuleId && existing.windowTitle === candidate.windowTitle
        && existing.sequence === candidate.sequence)) continue
      rules.push({ id: crypto.randomUUID(), ...candidate })
      added += 1
    }
  }
  return { ...(keeper.autoTypeRules || added ? { autoTypeRules: rules } : {}), urlRules: nextUrlRules, added }
}

export function planDuplicateEntryMerge(
  entries: readonly VaultEntry[],
  group: DuplicateEntryGroup,
  keeperId: string,
): DuplicateEntryMergePlan {
  const current = findDuplicateEntryGroups(entries).find((candidate) => candidate.key === group.key)
  const expectedIds = group.entries.map((entry) => `${entry.space}/${entry.id}`).sort()
  const currentIds = current?.entries.map((entry) => `${entry.space}/${entry.id}`).sort() ?? []
  if (!current || expectedIds.length !== currentIds.length || expectedIds.some((id, index) => id !== currentIds[index])) return { status: 'missing' }
  const currentGroup = current.entries
  const keeper = currentGroup.find((entry) => entry.id === keeperId)
  if (!keeper) return { status: 'missing' }
  const removed = currentGroup.filter((entry) => entry.id !== keeperId)
  const mergedTags = mergeTags(keeper, removed)
  const mergedUrls = mergeUrls(keeper, removed)
  const mergedFields = mergeFields(keeper, removed)
  const mergedAttachments = mergeAttachments(keeper, removed)
  const mergedAutoType = mergeAutoTypeRules(keeper, removed, mergedUrls.urlRules)
  const keeperPassword = entryField(keeper, 'password')
  const passwordVersions: MergedPasswordVersion[] = []
  for (const entry of removed) {
    const password = entryField(entry, 'password')
    if (password === '' || password === keeperPassword || passwordVersions.some((version) => version.password === password)) continue
    passwordVersions.push({ entryId: keeper.id, password, updatedAt: entry.updatedAt })
  }
  const merged: VaultEntry = {
    ...keeper,
    description: mergedFields.description,
    fields: mergedFields.fields,
    tags: mergedTags.tags,
    ...(mergedAutoType.urlRules ? { urlRules: mergedAutoType.urlRules } : {}),
    ...(mergedAttachments.attachments ? { attachments: mergedAttachments.attachments } : {}),
    ...(mergedAutoType.autoTypeRules ? { autoTypeRules: mergedAutoType.autoTypeRules } : {}),
    updatedAt: new Date().toISOString(),
  }
  let next = entries.map((entry) => entry === keeper ? merged : entry)
  let deletedCount = 0
  for (const entry of removed) {
    const deletion = planEntryDeletion(next, entry)
    if (deletion.status === 'pending-rotation') return { status: 'pending-rotation' }
    if (deletion.status !== 'ready' || !deletion.remaining.some((candidate) => candidate.space === keeper.space && candidate.id === keeper.id)) {
      return { status: 'missing' }
    }
    deletedCount += deletion.count
    next = deletion.remaining
  }
  return {
    status: 'ready', entries: next, deletedCount,
    addedTags: mergedTags.added, addedUrls: mergedUrls.added,
    addedFields: mergedFields.added, filledDescription: mergedFields.filledDescription,
    addedAttachments: mergedAttachments.added, addedAutoTypeRules: mergedAutoType.added,
    differentPasswords: removed.filter((entry) => entryField(entry, 'password') !== keeperPassword).length,
    passwordVersions,
  }
}
