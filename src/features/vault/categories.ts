import { getEntryPath, type SpaceKind, type VaultEntry } from './types'
import { t } from '../../i18n/translate.ts'

// i18n-data: these names are stored as category keys. Only a new folder's title is translated.
const money = '銀行・お金', mail = 'メール', publicOffice = '役所・公共', business = '業務のシステム'
// i18n-data: stored as category keys.
const person = '個人', unsorted = '未分類'
// i18n-data: stored as category keys.
const personalKinds = [money, mail, '買い物', 'ゲーム・Steam', 'SNS・動画', publicOffice, '開発']
const companyKinds = [money, mail, business, publicOffice]
/** Every built-in folder name. A new folder is titled with its translation. */
export const CATEGORY_NAMES: readonly string[] = [...new Set([person, unsorted, ...personalKinds, ...companyKinds])]

/** Owner folders carry a key without a slash; the folders under them use "owner/kind". */
export function isOwnerFolder(entry: Pick<VaultEntry, 'kind' | 'categoryKey'>) {
  return entry.kind === 'group' && Boolean(entry.categoryKey) && !entry.categoryKey!.includes('/')
}

/** Company names are the vault owner's data. They come from the registered folders, never from this file. */
function isCompanyKey(key?: string): key is string {
  return Boolean(key) && !key!.includes('/') && key !== person && key !== unsorted
}

// The codes form stable UUIDs for built-in folders. Devices creating the same
// initial tree offline must point logins to the same folder IDs when they sync.
const ownerCodes: Record<string, number> = { [person]: 1, [unsorted]: 4 }
// i18n-data: category keys, each with a stable folder code.
const kindCodes: Record<string, number> = {
  [money]: 1, [mail]: 2, '買い物': 3, 'ゲーム・Steam': 4, 'SNS・動画': 5, [publicOffice]: 6, '開発': 7, [business]: 8,
}
function templateRootId(space: SpaceKind, owner: string) {
  return 'eeebbedd-d5ef-4890-a711-' + ((space === 'personal' ? '1' : '2') + ownerCodes[owner] + '0').padStart(12, '0')
}
/** Kind codes are never 0, so the id differs from its root. Built-in roots end in 0 and get the kind code itself. */
function templateKindId(rootId: string, kind: string) {
  return rootId.slice(0, -1) + (parseInt(rootId.slice(-1), 16) ^ kindCodes[kind]).toString(16)
}

interface Folder { id: string; title: string; parentId: string | null; categoryKey?: string }
interface Owner extends Folder { name: string; categories: Folder[] }
export interface CategoryPlan { space: SpaceKind; owners: Owner[] }
export interface CategoryChoice { entryId: string; folderId: string; referenceId?: string }

const folderShape = ({ id, title, parentId, categoryKey }: VaultEntry): Folder => ({ id, title, parentId, categoryKey })

/** A preview holds only folder metadata. Pending folders get written on confirmation. */
export function planCategories(entries: VaultEntry[], space: SpaceKind): CategoryPlan {
  const groups = entries.filter(entry => entry.kind === 'group' && entry.space === space)
  const template = (id: string, key: string, title: string, parentId: string | null): Folder => {
    const existing = groups.find(group => group.categoryKey === key)
      ?? groups.find(group => !group.categoryKey && (group.title === title || group.title === t(title)) && group.parentId === parentId)
    return existing ? { ...folderShape(existing), categoryKey: key } : { id, parentId, title: t(title), categoryKey: key }
  }
  const roots = groups.filter(group => group.parentId === null)
  const companies = [...new Set(roots.map(group => group.categoryKey).filter(isCompanyKey))].sort()
  const candidates: Owner[] = [
    { name: person, kinds: personalKinds },
    ...companies.map(name => ({ name, kinds: companyKinds })),
    { name: unsorted, kinds: [] },
  ].map(({ name, kinds }) => {
    const registered = roots.find(group => group.categoryKey === name)
    const root = isCompanyKey(name) && registered ? folderShape(registered) : template(templateRootId(space, name), name, name, null)
    const categories = kinds.map(title => template(templateKindId(root.id, title), `${name}/${title}`, title, root.id))
      .filter(folder => folder.parentId === root.id)
    const present = new Set(categories.map(folder => folder.id))
    for (const group of groups) {
      if (group.parentId === root.id && !present.has(group.id)) categories.push(folderShape(group))
    }
    return { ...root, name, categories }
  })
  const builtInIds = new Set(candidates.map(owner => owner.id))
  for (const root of roots) {
    if (builtInIds.has(root.id)) continue
    candidates.push({
      ...folderShape(root),
      name: root.id,
      categories: groups.filter(group => group.parentId === root.id).map(folderShape),
    })
  }
  return { space, owners: candidates }
}

/** Match public service metadata only. Login identity is not evidence of ownership. i18n-data: returns category keys. */
export function suggestCategory(title: string, url: string): string | undefined {
  let host = ''
  try { host = new URL(url).hostname.toLowerCase() } catch { /* A title can be used on its own. */ }
  const name = title.normalize('NFKC').toLowerCase()
  if (/銀行|証券|決済|クレジット|信用金庫|ネットバンク|\bbank(ing)?\b/.test(name) || /(^|[.-])bank([.-]|$)/.test(host)) return money
  if (/メール|\b(gmail|outlook|webmail)\b/.test(name) || /^(mail|webmail|outlook)\./.test(host) || host === 'gmail.com') return mail
  if (/役所|役場|自治体|公共|マイナポータル|e-tax/.test(name) || /\.(go|lg)\.jp$/.test(host)) return publicOffice
  if (/勤怠|会計/.test(name)) return business
  if (/ゲーム|steam/.test(name) || /(^|\.)(steampowered|steamcommunity)\.com$/.test(host)) return 'ゲーム・Steam'
  if (/買い物|通販|ショッピング|amazon|楽天/.test(name) || /(^|\.)(amazon\.co\.jp|rakuten\.co\.jp|amazon\.com)$/.test(host)) return '買い物'
  if (/動画|youtube|instagram|tiktok|\bsns\b/.test(name) || /(^|\.)(youtube\.com|instagram\.com|tiktok\.com|x\.com)$/.test(host)) return 'SNS・動画'
  if (/github|gitlab|サーバ|\bnas\b/.test(name) || /(^|\.)(github|gitlab)\.com$/.test(host)) return '開発'
  return undefined
}

/** The reference picker works between exactly two registered companies. */
export function otherCompany(plan: CategoryPlan, owner: Owner) {
  const companies = plan.owners.filter(item => isCompanyKey(item.categoryKey))
  return companies.length === 2 && companies.includes(owner) ? companies.find(item => item !== owner) : undefined
}

export function suggestedFolder(owner: Owner, kind?: string): Folder | undefined {
  if (!kind) return undefined
  const matches = owner.categories.filter(folder => folder.categoryKey?.split('/')[1] === kind || folder.title === kind)
  return matches.length === 1 ? matches[0] : undefined
}

/** Only folders already in this space are selectable in the entry editor. */
export function suggestedEntryFolderIds(entries: VaultEntry[], space: SpaceKind, title: string, url: string, tags: string[], editingId?: string): Set<string> {
  const scope = entries.filter(entry => entry.space === space)
  const existing = new Set(scope.filter(entry => entry.kind === 'group').map(entry => entry.id))
  const result = new Set<string>()
  const kind = suggestCategory(title, url)
  if (kind) {
    for (const owner of planCategories(scope, space).owners) {
      const folder = suggestedFolder(owner, kind)
      if (folder && existing.has(folder.id)) result.add(folder.id)
    }
  }
  const name = title.trim().toLowerCase()
  const labels = new Set(tags.map(tag => tag.trim().toLowerCase()).filter(Boolean))
  for (const entry of scope) {
    if (entry.kind !== 'login' || entry.id === editingId || !entry.parentId || !existing.has(entry.parentId)) continue
    if ((name && entry.title.trim().toLowerCase() === name) || entry.tags.some(tag => labels.has(tag.trim().toLowerCase()))) {
      result.add(entry.parentId)
    }
  }
  return result
}

export function applyCategoryChoices(entries: VaultEntry[], space: SpaceKind, plan: CategoryPlan, choices: CategoryChoice[], createFolders = false): VaultEntry[] {
  if (plan.space !== space) throw new Error(t('金庫を確認してください。'))
  if (!choices.length && !createFolders) return entries
  const byId = new Map(entries.map(entry => [entry.id, entry]))
  const destinations = new Map<string, Owner>()
  const now = new Date().toISOString()
  for (const owner of plan.owners) {
    for (const folder of [owner, ...owner.categories]) {
      destinations.set(folder.id, owner)
      const existing = byId.get(folder.id)
      if (existing) {
        if (existing.kind !== 'group' || existing.space !== space || existing.parentId !== folder.parentId || existing.title !== folder.title) {
          throw new Error(t('分類先が変わりました。画面を開き直してください。'))
        }
        if (folder.categoryKey && existing.categoryKey !== folder.categoryKey) byId.set(folder.id, { ...existing, categoryKey: folder.categoryKey, updatedAt: now })
      } else {
        byId.set(folder.id, { id: folder.id, title: folder.title, parentId: folder.parentId, categoryKey: folder.categoryKey,
          kind: 'group', space, fields: [], tags: [], favorite: false, url: '', description: '', environment: 'other', ownerLabel: '', updatedAt: now })
      }
    }
  }
  for (const choice of choices) {
    const entry = byId.get(choice.entryId)
    const owner = destinations.get(choice.folderId)
    if (!entry || entry.kind !== 'login' || entry.space !== space || !owner) throw new Error(t('項目と分類先を確認してください。'))
    if (choice.referenceId && (!otherCompany(plan, owner) || destinations.get(choice.referenceId) !== otherCompany(plan, owner))) {
      throw new Error(t('参照先はもう一方の会社から選んでください。'))
    }
    byId.set(entry.id, { ...entry, parentId: choice.folderId, referenceCategoryId: choice.referenceId, updatedAt: now })
  }
  return [...byId.values()]
}

export function referenceEntries(entries: VaultEntry[], folderId: string): VaultEntry[] {
  const folder = entries.find(entry => entry.id === folderId && entry.kind === 'group')
  if (!folder) return []
  const scope = entries.filter(entry => entry.space === folder.space)
  const ownerOf = (id: string) => getEntryPath(scope, id)[0]?.categoryKey
  const owner = ownerOf(folderId)
  if (!isCompanyKey(owner)) return []
  return scope.filter(entry => {
    if (entry.kind !== 'login' || entry.referenceCategoryId !== folderId) return false
    const source = ownerOf(entry.id)
    return isCompanyKey(source) && source !== owner
  })
}
