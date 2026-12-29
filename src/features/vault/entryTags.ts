import type { SpaceKind, VaultEntry } from './types'
import { t } from '../../i18n/translate'

export interface EntryTagCount {
  label: string
  count: number
}

const tagCollator = new Intl.Collator('ja', { sensitivity: 'base' })

export function normalizeEntryTag(tag: string): string {
  return tag.normalize('NFKC').trim().toLocaleLowerCase('ja')
}

/**
 * Nested tags (1Password's "parent/child"): "/" separates the levels. The key of a tag path is the
 * normalized tag with the spaces around each part and empty parts dropped, so "work / client",
 * the same with a full-width slash (NFKC turns it into "/") and "work/client" are one place in the tree.
 */
export function tagPathKey(tag: string): string {
  return normalizeEntryTag(tag).split('/').map((part) => part.trim()).filter(Boolean).join('/')
}

/** True when `tag` is `ancestor` itself or lies below it; "workshop" is not below "work". */
export function tagWithin(tag: string, ancestor: string): boolean {
  const key = tagPathKey(tag), parent = tagPathKey(ancestor)
  return Boolean(parent) && (key === parent || key.startsWith(`${parent}/`))
}

/** The written parts of a tag path, as the person typed them (trimmed, empty parts dropped). */
export function tagPathParts(tag: string): string[] {
  const parts = tag.split(/[/／]/u).map((part) => part.trim()).filter(Boolean)
  // A character that NFKC turns into "/" (other than the full-width slash) would split the key
  // differently; the key's own parts are then the safe display.
  const keyParts = tagPathKey(tag).split('/').filter(Boolean)
  return parts.length === keyParts.length ? parts : keyParts
}

/** The new name of `tag` when the tag `source` (at or above it) is renamed to `label`. */
export function renamedTagPath(tag: string, source: string, label: string): string {
  const depth = tagPathKey(source).split('/').length
  return [label.trim(), ...tagPathParts(tag).slice(depth)].join('/')
}

export function toggleEntryTag(current: string | null, next: string, tags: readonly EntryTagCount[]): string | null {
  const normalizedNext = normalizeEntryTag(next)
  if (current && normalizeEntryTag(current) === normalizedNext) return null
  return tags.find(tag => normalizeEntryTag(tag.label) === normalizedNext)?.label ?? next.trim()
}

export function resolveEntryTag(selected: string | null, tags: readonly EntryTagCount[]): string | null {
  if (!selected) return null
  return tags.find(tag => normalizeEntryTag(tag.label) === normalizeEntryTag(selected))?.label ?? null
}

export function collectEntryTags(entries: readonly VaultEntry[]): EntryTagCount[] {
  const counts = new Map<string, EntryTagCount>()
  for (const entry of entries) {
    const seen = new Set<string>()
    for (const rawTag of entry.tags) {
      const key = normalizeEntryTag(rawTag)
      if (!key || seen.has(key)) continue
      seen.add(key)
      const current = counts.get(key)
      if (current) current.count += 1
      else counts.set(key, { label: rawTag.trim(), count: 1 })
    }
  }
  return [...counts.values()].sort((left, right) => tagCollator.compare(left.label, right.label))
}

/** Items carrying the selected tag or any tag below it (a parent shows its children's items). */
export function filterEntriesByTag(entries: readonly VaultEntry[], selectedTag: string | null): VaultEntry[] {
  const selected = selectedTag ? tagPathKey(selectedTag) : ''
  if (!selected) return [...entries]
  return entries.filter(entry => entry.tags.some(tag => tagWithin(tag, selected)))
}

export interface EntryTagMutationResult {
  entries: VaultEntry[]
  changed: number
}

export interface EntryTagRenamePreview {
  label: string
  affected: number
  mergeCount?: number
  /** How many tags below the renamed one get the new parent name too. */
  childTags?: number
}

function checkedTagLabel(value: string): string {
  const label = value.trim()
  if (!label) throw new Error(t('新しいタグの名前を入力してください。'))
  if (label.includes(',')) throw new Error(t('タグの名前に読点は使えません。'))
  if (label.length > 24) throw new Error(t('タグの名前は24文字までです。'))
  return label
}

export function tagRenamePreview(tags: readonly EntryTagCount[], source: string, requested: string): EntryTagRenamePreview {
  const sourceKey = normalizeEntryTag(source)
  const requestedLabel = checkedTagLabel(requested)
  const targetKey = normalizeEntryTag(requestedLabel)
  const current = tags.find((tag) => normalizeEntryTag(tag.label) === sourceKey)
  // A parent known only through its children ("work" of "work/client") can be renamed as well.
  const children = tags.filter((tag) => normalizeEntryTag(tag.label) !== sourceKey && tagWithin(tag.label, source))
  if (!current && children.length === 0) throw new Error(t('タグが変更されました。開き直してください。'))
  const target = targetKey === sourceKey ? undefined : tags.find((tag) => normalizeEntryTag(tag.label) === targetKey)
  const label = target?.label ?? requestedLabel
  for (const child of children) {
    const renamed = renamedTagPath(child.label, source, label)
    if (renamed.length > 24) throw new Error(t('下の階層のタグ「{renamed}」が24文字を超えます。', { renamed }))
  }
  return {
    label,
    affected: current?.count ?? 0,
    ...(target ? { mergeCount: target.count } : {}),
    ...(children.length ? { childTags: children.length } : {}),
  }
}

function sameTags(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((tag, index) => tag === right[index])
}

export function renameEntryTag(
  entries: VaultEntry[], space: SpaceKind, source: string, requested: string, now: string,
): EntryTagMutationResult & { label: string } {
  const scopedTags = collectEntryTags(entries.filter((entry) => entry.space === space))
  const preview = tagRenamePreview(scopedTags, source, requested)
  const sourceKey = normalizeEntryTag(source)
  const targetKey = normalizeEntryTag(preview.label)
  // A child that lands on a tag already in use takes that tag's written form (it merges).
  const canonical = (tag: string) => scopedTags.find((known) => normalizeEntryTag(known.label) === normalizeEntryTag(tag))?.label ?? tag
  let changed = 0
  const next = entries.map((entry) => {
    if (entry.space !== space || !entry.tags.some((tag) => tagWithin(tag, source))) return entry
    const tags: string[] = []
    const seen = new Set<string>()
    for (const original of entry.tags) {
      const originalKey = normalizeEntryTag(original)
      const tag = originalKey === sourceKey ? preview.label
        : tagWithin(original, source) ? canonical(renamedTagPath(original, source, preview.label)) : original.trim()
      const key = originalKey === sourceKey ? targetKey : normalizeEntryTag(tag)
      if (!key || seen.has(key)) continue
      seen.add(key)
      tags.push(tag)
    }
    if (sameTags(entry.tags, tags)) return entry
    changed += 1
    return { ...entry, tags, updatedAt: now }
  })
  return { entries: changed ? next : entries, changed, label: preview.label }
}

export function removeEntryTag(
  entries: VaultEntry[], space: SpaceKind, source: string, now: string,
): EntryTagMutationResult {
  const sourceKey = normalizeEntryTag(source)
  if (!sourceKey) return { entries, changed: 0 }
  let changed = 0
  const next = entries.map((entry) => {
    if (entry.space !== space) return entry
    const tags = entry.tags.filter((tag) => normalizeEntryTag(tag) !== sourceKey)
    if (tags.length === entry.tags.length) return entry
    changed += 1
    return { ...entry, tags, updatedAt: now }
  })
  return { entries: changed ? next : entries, changed }
}
