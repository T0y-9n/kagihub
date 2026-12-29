/**
 * The tag tree of the sidebar and the tag manager (1Password's nested tags): "work/client" sits
 * under "work", and "work" appears even when no item carries it by itself. Identity (case,
 * full-width forms, spaces around "/") comes from entryTags.ts, the one place tags are compared.
 */
import { normalizeEntryTag, tagPathKey, tagPathParts, type EntryTagCount } from './entryTags'
import type { VaultEntry } from './types'

export interface TagTreeNode {
  /** Normalized path, the identity of the node ("work/client"). */
  key: string
  /** Written path, used as the selected tag and in labels ("work/client"). */
  path: string
  /** Last part of the path ("client"). */
  name: string
  /** The tag as items carry it, when some item carries exactly this tag. */
  label?: string
  /** Items carrying exactly this tag. */
  ownCount: number
  /** Items carrying this tag or a tag below it, each item counted once. */
  count: number
  children: TagTreeNode[]
}

const collator = new Intl.Collator('ja', { sensitivity: 'base' })

interface Growing {
  node: TagTreeNode
  members: Set<string>
  own: Set<string>
  children: Map<string, Growing>
}

/** Grows the tree from (tag, member) pairs; a member is an item, or a stand-in for one when only counts are known. */
function grow(pairs: Iterable<{ tag: string; member: string }>): TagTreeNode[] {
  const roots = new Map<string, Growing>()
  for (const { tag, member } of pairs) {
    const keyParts = tagPathKey(tag).split('/').filter(Boolean)
    if (keyParts.length === 0) continue
    const parts = tagPathParts(tag)
    let level = roots
    let current: Growing | undefined
    keyParts.forEach((_, depth) => {
      const key = keyParts.slice(0, depth + 1).join('/')
      let found = level.get(key)
      if (!found) {
        const path = parts.slice(0, depth + 1).join('/')
        found = { node: { key, path, name: parts[depth]!, ownCount: 0, count: 0, children: [] }, members: new Set(), own: new Set(), children: new Map() }
        level.set(key, found)
      }
      found.members.add(member)
      current = found
      level = found.children
    })
    if (!current) continue
    current.own.add(member)
    if (current.node.label === undefined) {
      // The node is named the way its own tag is written, even when a child was seen first.
      current.node.label = tag.trim()
      current.node.path = parts.join('/')
      current.node.name = parts.at(-1)!
    }
  }
  const finish = (level: Map<string, Growing>): TagTreeNode[] => [...level.values()]
    .map((growing) => ({ ...growing.node, ownCount: growing.own.size, count: growing.members.size, children: finish(growing.children) }))
    .sort((left, right) => collator.compare(left.name, right.name) || left.key.localeCompare(right.key))
  return finish(roots)
}

/** The tree of the tags on these items. */
export function buildTagTree(entries: readonly VaultEntry[]): TagTreeNode[] {
  return grow(entries.flatMap((entry) => {
    const member = `${entry.space}\u0000${entry.id}`
    const seen = new Set<string>()
    return entry.tags.filter((tag) => {
      const key = normalizeEntryTag(tag)
      if (!key || seen.has(key)) return false
      seen.add(key)
      return true
    }).map((tag) => ({ tag, member }))
  }))
}

/**
 * The tree of already counted tags (the tag manager). `ownCount` is exact; `count` adds up the
 * counts below, so an item carrying two child tags is counted twice there.
 */
export function tagTreeFromCounts(tags: readonly EntryTagCount[]): TagTreeNode[] {
  return grow(tags.flatMap((tag) => Array.from({ length: tag.count }, (_, index) => ({ tag: tag.label, member: `${normalizeEntryTag(tag.label)}\u0000${index}` }))))
}

/** The rows of the tree, parents before children; with `opened`, only the children of opened parents. */
export function flattenTagTree(nodes: readonly TagTreeNode[], opened?: ReadonlySet<string>, depth = 0): { node: TagTreeNode; depth: number }[] {
  return nodes.flatMap((node) => [
    { node, depth },
    ...(!opened || opened.has(node.key) ? flattenTagTree(node.children, opened, depth + 1) : []),
  ])
}

export function findTagNode(nodes: readonly TagTreeNode[], tag: string): TagTreeNode | undefined {
  const key = tagPathKey(tag)
  if (!key) return undefined
  let level = nodes
  let found: TagTreeNode | undefined
  const parts = key.split('/')
  for (let depth = 0; depth < parts.length; depth += 1) {
    const prefix = parts.slice(0, depth + 1).join('/')
    found = level.find((node) => node.key === prefix)
    if (!found) return undefined
    level = found.children
  }
  return found
}

/** The keys of the parents above a tag, top first ("work/client/CompanyA" -> "work", "work/client"). */
export function tagAncestorKeys(tag: string): string[] {
  const parts = tagPathKey(tag).split('/').filter(Boolean)
  return parts.slice(0, -1).map((_, index) => parts.slice(0, index + 1).join('/'))
}
