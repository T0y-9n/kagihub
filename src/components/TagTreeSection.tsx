import { ChevronDown, ChevronRight } from 'lucide-react'
import { useEffect, useState } from 'react'
import { tagPathKey } from '../features/vault/entryTags'
import { flattenTagTree, tagAncestorKeys, type TagTreeNode } from '../features/vault/tagTree'
import { t } from '../i18n'

/**
 * The tag tree under the service tree (1Password's nested tags). Parents start folded; the parents
 * of the chosen tag open so the choice is always visible. Choosing a parent shows its children's
 * items too (entryTags.ts `filterEntriesByTag`).
 */
export function TagTreeSection({ nodes, selectedTag, tagColor, onTagSelect }: {
  nodes: readonly TagTreeNode[]
  selectedTag: string | null
  /** `#RRGGBB` of the tag's color, if it has one. */
  tagColor?: (tag: string) => string | undefined
  onTagSelect: (path: string) => void
}) {
  const selectedKey = selectedTag ? tagPathKey(selectedTag) : ''
  const [opened, setOpened] = useState<ReadonlySet<string>>(() => new Set(selectedTag ? tagAncestorKeys(selectedTag) : []))
  useEffect(() => {
    if (!selectedTag) return
    const needed = tagAncestorKeys(selectedTag)
    setOpened((current) => needed.every((key) => current.has(key)) ? current : new Set([...current, ...needed]))
  }, [selectedTag])
  if (nodes.length === 0) return null
  const toggle = (key: string) => setOpened((current) => {
    const next = new Set(current)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    return next
  })
  return <section className="tag-tree" aria-label={t('タグ')}>
    <h3 className="tag-tree-heading">{t('タグ')}</h3>
    <ul className="tree-root tag-tree-root">
      {flattenTagTree(nodes, opened).map(({ node, depth }) => {
        const hasChildren = node.children.length > 0
        const open = opened.has(node.key)
        const hex = tagColor?.(node.path)
        return <li key={node.key}>
          <div className={`tree-row ${node.key === selectedKey ? 'is-selected' : ''}`} style={{ paddingInlineStart: `${12 + depth * 18}px` }}>
            {hasChildren
              ? <button className="tree-expand" type="button" aria-expanded={open} aria-label={open ? t('タグ「{path}」の下を閉じる', { path: node.path }) : t('タグ「{path}」の下を開く', { path: node.path })} onClick={() => toggle(node.key)}>
                {open ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
              </button>
              : <span className="tree-expand"><span className="tree-spacer" /></span>}
            <button className="tree-select" type="button" aria-label={t('タグ「{path}」で絞り込む', { path: node.path })} aria-pressed={node.key === selectedKey} onClick={() => onTagSelect(node.path)}>
              {hex && <span className="tag-color-dot" aria-hidden="true" style={{ background: hex }} />}
              <span>{node.name}</span>
              <span className="tag-tree-count">{node.count}</span>
            </button>
          </div>
        </li>
      })}
    </ul>
  </section>
}
