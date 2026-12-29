import type { SpaceKind, VaultEntry } from './types'
import { entryMatchesSearch } from './search'
import { t } from '../../i18n/translate.ts'

export interface RelatedItemSource {
  id?: string
  space: SpaceKind
  relatedIds?: readonly string[]
}

export interface RelatedItemTarget {
  id: string
  title: string
  url: string
  state: 'active' | 'archived' | 'deleted'
}

export interface RelatedItemGroups {
  outgoing: RelatedItemTarget[]
  incoming: RelatedItemTarget[]
}

function isArchived(entry: VaultEntry): boolean {
  return entry.archived === true
}

function visibleTarget(entry: VaultEntry): RelatedItemTarget {
  return { id: entry.id, title: entry.title, url: entry.url, state: isArchived(entry) ? 'archived' : 'active' }
}

export function relatedItemCandidates(
  entries: readonly VaultEntry[],
  source: RelatedItemSource,
  query: string,
): VaultEntry[] {
  if (!query.trim()) return []
  const excluded = new Set(source.relatedIds ?? [])
  if (source.id) excluded.add(source.id)
  return entries.filter((entry) => entry.space === source.space && !excluded.has(entry.id)
    && !(source.id && entry.relatedIds?.includes(source.id))
    && entryMatchesSearch(entry, entries, query, 'title-url'))
}

export function relatedItemsFor(entries: readonly VaultEntry[], source: VaultEntry): RelatedItemGroups {
  const inSpace = entries.filter((entry) => entry.space === source.space)
  const byId = new Map(inSpace.map((entry) => [entry.id, entry]))
  const outgoing = (source.relatedIds ?? []).map((id): RelatedItemTarget => {
    const target = byId.get(id)
    return target ? visibleTarget(target) : { id, title: t('削除された項目'), url: '', state: 'deleted' }
  })
  const incoming = inSpace.filter((entry) => entry.id !== source.id && entry.relatedIds?.includes(source.id))
    .map(visibleTarget)
  return { outgoing, incoming }
}

/** Which list must be shown to open a related item; null when it is missing or in another space. */
export function relatedItemOpenView(entries: readonly VaultEntry[], space: string, id: string): { archiveView: boolean } | null {
  const target = entries.find(item => item.id === id && item.space === space)
  return target ? { archiveView: isArchived(target) } : null
}

export function validatedRelatedIds(
  entries: readonly VaultEntry[],
  source: Pick<VaultEntry, 'id' | 'space' | 'relatedIds'> | undefined,
  requested: readonly string[] | undefined,
  nextSpace: SpaceKind,
  canChange: boolean,
): string[] {
  if (!canChange) return source?.space === nextSpace ? [...(source.relatedIds ?? [])] : []
  const previous = source?.space === nextSpace ? new Set(source.relatedIds ?? []) : new Set<string>()
  const validTargets = new Set(entries.filter((entry) => entry.space === nextSpace && entry.id !== source?.id
    && !(source?.id && entry.relatedIds?.includes(source.id))).map((entry) => entry.id))
  const knownIds = new Set(entries.map((entry) => entry.id))
  const result: string[] = []
  for (const id of requested ?? []) {
    if (typeof id !== 'string' || !id.trim()) continue
    if (id === source?.id || result.includes(id)) continue
    // A missing target already stored on this item remains visible as deleted until the person removes it.
    if (validTargets.has(id) || (previous.has(id) && !knownIds.has(id))) result.push(id)
  }
  return result
}
