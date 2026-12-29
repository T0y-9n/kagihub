import { shownDay } from '../features/vault/expiryDay'
import { Archive, ChevronRight, Folder, KeyRound, Plus, Star } from 'lucide-react'
import type { ReactNode } from 'react'
import type { VaultEntry } from '../features/vault/types'
import { displayPath, entryField } from '../features/vault/types'
import { mostUrgentExpiry, type DateExpiry } from '../features/vault/dateExpiry'
import { environmentLabel, isItemKind, itemSummary } from '../features/vault/itemKinds'
import { envRegistration } from '../features/vault/osEnvironment'
import { ENTRY_SORT_OPTIONS, type EntrySort } from '../features/vault/entrySort'
import type { EntryTagCount } from '../features/vault/entryTags'
import { flattenTagTree, type TagTreeNode } from '../features/vault/tagTree'
import type { ListSelectionModifiers } from '../features/vault/selection'
import { EntryIcon } from './EntryIcon'
import { entryColorDefinition } from '../features/vault/entryColor'
import { signInProviderLabel } from '../features/vault/signInWith'
import { resolveUsableEntryReferences, type FieldReferenceOptions } from '../features/vault/fieldReferences'
import { t } from '../i18n'

interface Props {
  entries: VaultEntry[]
  allEntries: VaultEntry[]
  selectedId: string | null
  selectedIds?: ReadonlySet<string>
  search: string
  heading: string
  showFolderNames?: boolean
  leadingContent?: ReactNode
  sort: EntrySort
  tags: readonly EntryTagCount[]
  /** When given, the filter lists the tag tree instead: parents known only by their children too. */
  tagTree?: readonly TagTreeNode[]
  selectedTag: string | null
  onTagChange: (tag: string | null) => void
  onManageTags?: () => void
  onSortChange: (sort: EntrySort) => void
  onSelect: (id: string, modifiers: ListSelectionModifiers) => void
  onCreate?: () => void
  onClearSelection?: () => void
  onExitArchive?: () => void
  canUseReference?: FieldReferenceOptions['canUse']
}

function expiryChipText(expiry: DateExpiry): string {
  return expiry.state === 'expired' ? t('期限切れ') : expiry.daysLeft === 0 ? t('今日まで') : t('あと{daysLeft}日', { daysLeft: expiry.daysLeft })
}

/** What a row says besides its name. The login ID stays out: names and URLs are all an assistant reading the screen may see. */
function rowDescription(folderName: string | undefined, entry: VaultEntry): string | undefined {
  const expiry = mostUrgentExpiry(entry)
  return [folderName, expiry && `${t(expiry.label)} ${shownDay(expiry.expiresOn)} ${expiryChipText(expiry)}`].filter(Boolean).join(t('、')) || undefined
}

/** A textual mark for the most urgent expiry of an item; its title names the date it counts. */
function ExpiryChip({ entry }: { entry: VaultEntry }) {
  const expiry = mostUrgentExpiry(entry)
  if (!expiry) return null
  return <span className={`entry-expiry ${expiry.state}`} title={`${t(expiry.label)} ${shownDay(expiry.expiresOn)}`}>
    {expiryChipText(expiry)}
  </span>
}

const MANAGE_TAGS_VALUE = '__key_vault_manage_tags__'

export function EntryList({ entries, allEntries, selectedId, selectedIds, search, heading, showFolderNames = false, leadingContent, sort, tags, tagTree, selectedTag, onTagChange, onManageTags, onSortChange, onSelect, onCreate, onClearSelection, onExitArchive, canUseReference }: Props) {
  const bulkCount = selectedIds?.size ?? 0
  const resolvedByKey = new Map(resolveUsableEntryReferences(allEntries, { canUse: canUseReference }).map((entry) => [`${entry.space}\u0000${entry.id}`, entry]))
  const shownEntries = entries.map((entry) => resolvedByKey.get(`${entry.space}\u0000${entry.id}`) ?? {
    ...entry,
    title: t('参照を解けない項目'),
    url: '',
    description: '',
    fields: entry.fields.map((field) => ({ ...field, value: '' })),
  })
  const tagOptions = tagTree
    ? flattenTagTree(tagTree).map(({ node }) => ({ value: node.path, count: node.count }))
    : tags.map(tag => ({ value: tag.label, count: tag.count }))
  const baseNames = shownEntries.map(entry => entry.url ? `${entry.title} ${entry.url}` : entry.title)
  const nameCounts = new Map<string, number>()
  for (const name of baseNames) nameCounts.set(name, (nameCounts.get(name) ?? 0) + 1)
  const folderNames = showFolderNames ? new Map(allEntries.filter(entry => entry.kind === 'group').map(entry => [entry.id, entry.title])) : null
  return <section className="pane list-pane" aria-label={search ? t('検索結果') : t('現在の階層')}>
    <div className={onExitArchive ? 'pane-heading archive-heading' : 'pane-heading'}>
      <div><span className="eyebrow">{search ? t('{entriesCount}件見つかりました', { entriesCount: entries.length }) : t('現在の場所')}</span><h2>{search ? t('「{search}」の検索結果', { search }) : heading}</h2></div>
      <div className="entry-list-actions">
        {(tagOptions.length > 0 || onManageTags) && <label>{t('タグ：')}
          <select aria-label={t('タグで絞り込む')} value={selectedTag ?? ''} onChange={event => {
            if (event.target.value === MANAGE_TAGS_VALUE) { onManageTags?.(); return }
            onTagChange(event.target.value || null)
          }}>
            <option value="">{t('すべて')}</option>
            {tagOptions.map(tag => <option key={tag.value} value={tag.value}>{t('{value}（{count}）', { value: tag.value, count: tag.count })}</option>)}
            {onManageTags && <option value={MANAGE_TAGS_VALUE}>{t('タグを整理…')}</option>}
          </select>
        </label>}
        <label><span>{t('並べ替え：')}</span>
          <select aria-label={t('並べ替え：')} value={sort} onChange={event => onSortChange(event.target.value as EntrySort)}>
            {ENTRY_SORT_OPTIONS.map(option => <option key={option.value} value={option.value}>{t(option.label)}</option>)}
          </select>
        </label>
        {onExitArchive && <button type="button" className="secondary small archive-return" onClick={onExitArchive}>{t('通常の一覧に戻る')}</button>}
        {onCreate && <button type="button" className="primary small" onClick={onCreate}><Plus size={16} />{t('登録')}</button>}
      </div>
    </div>
    {bulkCount > 1 && <div className="pane-heading" role="toolbar" aria-label={t('{bulkCount}件の選択操作', { bulkCount })}>
      <div><span className="eyebrow">{t('選択中')}</span><strong role="status" aria-live="polite">{t('{count}件を選択中', { count: bulkCount })}</strong></div>
      <div className="entry-list-actions">
        <button type="button" className="text-button" onClick={onClearSelection}>{t('選択を外す')}</button>
      </div>
    </div>}
    {leadingContent}
    <div className="entry-list">
      {entries.length === 0 && !leadingContent && <div className="empty-state">
        {onExitArchive ? <Archive size={26} aria-hidden="true" /> : <KeyRound size={26} />}
        <p>{search ? t('条件に合う項目がありません') : onExitArchive ? t('アーカイブした項目はありません') : t('この中は空です')}</p>
        {onExitArchive && !search && <p>{t('項目の … メニューの「アーカイブ」で、ここへ移せます。')}</p>}
      </div>}
      {shownEntries.map((entry, index) => {
        const baseName = baseNames[index]!
        const accessibleName = (nameCounts.get(baseName) ?? 0) > 1 ? t('{baseName}（{value}件目）', { baseName, value: index + 1 }) : baseName
        const folderName = folderNames ? folderNames.get(entry.parentId ?? '') ?? t('フォルダーなし') : undefined
        const isSelected = selectedIds?.has(entry.id) || selectedId === entry.id
        const color = entry.kind === 'group' ? undefined : entryColorDefinition(entry.color)
        return <button type="button" key={entry.id} className={`entry-card ${isSelected ? 'is-selected' : ''}`}
          aria-label={accessibleName} aria-description={rowDescription(folderName, entry)} aria-pressed={Boolean(isSelected)} onClick={event => onSelect(entry.id, {
            toggle: event.ctrlKey || event.metaKey,
            range: event.shiftKey,
          })}>
        {/* A thin bar on the left edge: the row keeps its height and its text keeps its contrast. */}
        {color && <span className="entry-color-bar" aria-hidden="true" style={{ background: color.hex }} />}
        <span className={`entry-icon ${entry.kind}`}><EntryIcon title={entry.title} url={entry.url} kind={entry.kind} icon={entry.icon} customIcon={entry.customIcon} space={entry.space} size={19} /></span>
        <span className="entry-card-copy">
          <span className="entry-title">
            <span className="entry-name">{entry.title}</span>
            {entry.favorite && <Star className="favorite" size={14} fill="currentColor" />}
            {entry.environment !== 'other' && <span className="entry-tag">{environmentLabel(entry.environment)}</span>}
          </span>
          <span className="entry-path">
            <span className="entry-sub">{search ? displayPath(allEntries, entry.id) : entry.description || (entry.kind === 'group' ? t('フォルダー') : isItemKind(entry.kind) ? itemSummary(entry) : entry.url)}</span>
            {entry.kind === 'login' && <span className="entry-id">{entry.signInWith ? t('{signInProviderLabel} でログイン', { signInProviderLabel: signInProviderLabel(entry.signInWith.provider) }) : entryField(entry, 'username') || t('ID未登録')}</span>}
            {isItemKind(entry.kind) && search && <span className="entry-id">{itemSummary(entry)}</span>}
            <ExpiryChip entry={entry} />
            {envRegistration(entry) && <span className="entry-env-registered" title={t('OS の環境変数に登録中')}>{t('登録中')}</span>}
          </span>
          {folderName && <span className="entry-folder" title={folderName}><Folder size={12} aria-hidden="true" /><span>{folderName}</span></span>}
        </span>
        <ChevronRight size={18} className="entry-chevron" />
      </button>})}
    </div>
  </section>
}
