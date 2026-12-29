import { Archive, ChevronDown, ChevronRight, Folder, List, Plus, Star } from 'lucide-react'
import { useState } from 'react'
import type { SpaceKind, VaultTreeNode } from '../features/vault/types'
import type { TagTreeNode } from '../features/vault/tagTree'
import { EntryIcon } from './EntryIcon'
import { TagTreeSection } from './TagTreeSection'
import { t } from '../i18n'

interface Props {
  tree: VaultTreeNode[]
  selectedId: string | null
  space: SpaceKind
  onSelect: (id: string) => void
  onCreate: (parentId: string | null) => void
  showEmptyActions?: boolean
  collections?: {
    allCount: number
    favoriteCount: number
    archiveCount?: number
    selected: 'all' | 'favorites' | 'archive' | null
    onSelect: (collection: 'all' | 'favorites' | 'archive') => void
  }
  /** The tags of the space, shown under the services; omitted, the sidebar has no tag section. */
  tagTree?: readonly TagTreeNode[]
  selectedTag?: string | null
  tagColor?: (tag: string) => string | undefined
  onTagSelect?: (path: string) => void
}

function TreeItem({ node, selectedId, onSelect, onCreate, depth = 0 }: { node: VaultTreeNode; selectedId: string | null; onSelect: (id: string) => void; onCreate: (id: string) => void; depth?: number }) {
  const [expanded, setExpanded] = useState(true)
  const hasChildren = node.children.length > 0
  return <li>
    <div className={`tree-row ${selectedId === node.id ? 'is-selected' : ''}`} style={{ paddingInlineStart: `${12 + depth * 18}px` }}>
      <button className="tree-expand" type="button" onClick={() => setExpanded(!expanded)} aria-label={expanded ? t('{title}を閉じる', { title: node.title }) : t('{title}を開く', { title: node.title })} disabled={!hasChildren}>
        {hasChildren ? expanded ? <ChevronDown size={15} /> : <ChevronRight size={15} /> : <span className="tree-spacer" />}
      </button>
      <button className="tree-select" type="button" onClick={() => onSelect(node.id)}>
        <EntryIcon title={node.title} url={node.url} kind={node.kind} icon={node.icon} size={16} />
        <span>{node.title}</span>
      </button>
      <button className="tree-add" type="button" onClick={() => onCreate(node.id)} aria-label={t('{title}の中に登録', { title: node.title })}><Plus size={15} /></button>
    </div>
    {expanded && hasChildren && <ul>{node.children.map((child) => <TreeItem key={child.id} node={child} selectedId={selectedId} onSelect={onSelect} onCreate={onCreate} depth={depth + 1} />)}</ul>}
  </li>
}

export function TreePane({ tree, selectedId, space, onSelect, onCreate, showEmptyActions = true, collections, tagTree, selectedTag = null, tagColor, onTagSelect }: Props) {
  return <aside className="pane tree-pane" aria-label={t('フォルダーと項目')}>
    <div className="pane-heading">
      <div><span className="eyebrow">{space === 'shared' ? t('チームで使う') : t('自分だけで使う')}</span><h2>{t('フォルダーと項目')}</h2></div>
      {(tree.length > 0 || showEmptyActions) && <button type="button" className="icon-button" onClick={() => onCreate(null)} aria-label={t('ルートに登録')}><Plus size={18} /></button>}
    </div>
    {collections && <ul className="tree-collections">
      <li className={`tree-row tree-collection${collections.selected === 'all' ? ' is-selected' : ''}`}>
        <button className="tree-select" type="button" aria-pressed={collections.selected === 'all'} onClick={() => collections.onSelect('all')}>
          <List size={16} aria-hidden="true" /><span className="tree-collection-label">{t('すべての項目')}</span><span className="tree-collection-count">{collections.allCount}</span>
        </button>
      </li>
      {collections.favoriteCount > 0 && <li className={`tree-row tree-collection${collections.selected === 'favorites' ? ' is-selected' : ''}`}>
        <button className="tree-select" type="button" aria-pressed={collections.selected === 'favorites'} onClick={() => collections.onSelect('favorites')}>
          <Star size={16} aria-hidden="true" /><span className="tree-collection-label">{t('お気に入り')}</span><span className="tree-collection-count">{collections.favoriteCount}</span>
        </button>
      </li>}
      {((collections.archiveCount ?? 0) > 0 || collections.selected === 'archive') && <li className={`tree-row tree-collection${collections.selected === 'archive' ? ' is-selected' : ''}`}>
        <button className="tree-select" type="button" data-collection="archive" aria-pressed={collections.selected === 'archive'} onClick={() => collections.onSelect('archive')}>
          <Archive size={16} aria-hidden="true" /><span className="tree-collection-label">{t('アーカイブ')}</span><span className="tree-collection-count">{collections.archiveCount ?? 0}</span>
        </button>
      </li>}
    </ul>}
    {tree.length > 0 ? <ul className="tree-root">{tree.map((node) => <TreeItem key={node.id} node={node} selectedId={selectedId} onSelect={onSelect} onCreate={onCreate} />)}</ul> : showEmptyActions && <div className="empty-state"><Folder size={26} /><p>{t('まだ登録がありません')}</p><button className="text-button" type="button" onClick={() => onCreate(null)}>{t('最初の項目を登録')}</button></div>}
    {tagTree && onTagSelect && <TagTreeSection nodes={tagTree} selectedTag={selectedTag} tagColor={tagColor} onTagSelect={onTagSelect} />}
  </aside>
}
