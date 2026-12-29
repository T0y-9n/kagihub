import { failureText } from '../i18n/failureText'
import { Archive, ArchiveRestore, FolderInput, Printer, Star, Tags, Trash2 } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { isBulkSelectionEscape } from './quick_action_state'
import { t } from '../i18n'

type BulkMode = 'move' | 'add-tag' | 'remove-tag' | null

export interface BulkQuickActionProps {
  count: number
  groups: { id: string; title: string }[]
  tags: string[]
  onMove: (parentId: string | null) => Promise<void>
  onAddTag: (tag: string) => Promise<void>
  onRemoveTag: (tag: string) => Promise<void>
  onFavorite: (favorite: boolean) => Promise<void>
  /** Archives the selection, or brings it back when the archive list is on show. */
  onArchive: (archived: boolean) => Promise<void>
  archiveView?: boolean
  onDelete: () => Promise<boolean | void>
  onClear: () => void
  /** Opens the print dialog for the selection (it asks for the passphrase again). */
  onPrint?: () => void
}

export function BulkQuickActions({ count, groups, tags, onMove, onAddTag, onRemoveTag, onFavorite, onArchive, archiveView = false, onDelete, onClear, onPrint }: BulkQuickActionProps) {
  const [mode, setMode] = useState<BulkMode>(null)
  const [destination, setDestination] = useState('')
  const [tag, setTag] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const input = useRef<HTMLInputElement>(null)
  const select = useRef<HTMLSelectElement>(null)

  useEffect(() => {
    if (mode === 'add-tag') input.current?.focus()
    else if (mode) select.current?.focus()
  }, [mode])

  const run = async (action: () => Promise<boolean | void>) => {
    if (busy) return
    setBusy(true); setError('')
    try { await action() }
    catch (cause) { setError(failureText(cause, t('操作を保存できませんでした。'))) }
    finally { setBusy(false) }
  }

  const leaveSelection = (event: React.KeyboardEvent<HTMLInputElement | HTMLSelectElement>) => {
    if (!isBulkSelectionEscape(event.key, count)) return
    event.preventDefault()
    event.stopPropagation()
    onClear()
  }

  if (mode) return <>
    <span role="status">{t('{count}件を選択中', { count })}</span>
    {mode === 'move' && <label>{t('移動先')}
      <select ref={select} className="quick-actions-menu" value={destination} onChange={event => setDestination(event.target.value)} onKeyDown={leaveSelection} aria-label={t('{count}件の移動先', { count })}>
        <option value="">{t('一番上')}</option>
        {groups.map(group => <option key={group.id} value={group.id}>{group.title}</option>)}
      </select>
    </label>}
    {mode === 'add-tag' && <label>{t('足すタグ')}
      <input ref={input} className="quick-actions-menu" value={tag} maxLength={24} onChange={event => setTag(event.target.value)} onKeyDown={leaveSelection} aria-label={t('{count}件に足すタグ', { count })} />
    </label>}
    {mode === 'remove-tag' && <label>{t('外すタグ')}
      <select ref={select} className="quick-actions-menu" value={tag} onChange={event => setTag(event.target.value)} onKeyDown={leaveSelection} aria-label={t('{count}件から外すタグ', { count })}>
        <option value="">{t('選んでください')}</option>
        {tags.map(value => <option key={value} value={value}>{value}</option>)}
      </select>
    </label>}
    {error && <span role="alert">{error}</span>}
    <button type="button" disabled={busy || ((mode === 'add-tag' || mode === 'remove-tag') && !tag.trim())} onClick={() => void run(() => mode === 'move' ? onMove(destination || null) : mode === 'add-tag' ? onAddTag(tag.trim()) : onRemoveTag(tag))}>{t('反映する')}</button>
    <button type="button" disabled={busy} onClick={() => { setMode(null); setError('') }}>{t('戻る')}</button>
  </>

  return <>
    <span role="status">{t('{count}件を選択中', { count })}</span>
    <button type="button" aria-label={t('{count}件をグループへ移す', { count })} onClick={() => setMode('move')}><FolderInput size={17} />{t('グループへ移す')}</button>
    <button type="button" aria-label={t('{count}件にタグを追加', { count })} onClick={() => setMode('add-tag')}><Tags size={17} />{t('タグを足す')}</button>
    <button type="button" aria-label={t('{count}件からタグを外す', { count })} disabled={tags.length === 0} onClick={() => { setTag(''); setMode('remove-tag') }}><Tags size={17} />{t('タグを外す')}</button>
    <button type="button" aria-label={t('{count}件をお気に入りにする', { count })} disabled={busy} onClick={() => void run(() => onFavorite(true))}><Star size={17} />{t('お気に入りにする')}</button>
    <button type="button" aria-label={t('{count}件をお気に入りから外す', { count })} disabled={busy} onClick={() => void run(() => onFavorite(false))}><Star size={17} />{t('お気に入りから外す')}</button>
    {archiveView
      ? <button type="button" aria-label={t('{count}件をアーカイブから戻す', { count })} disabled={busy} onClick={() => void run(() => onArchive(false))}><ArchiveRestore size={17} />{t('アーカイブから戻す')}</button>
      : <button type="button" aria-label={t('{count}件をアーカイブへ移す', { count })} disabled={busy} onClick={() => void run(() => onArchive(true))}><Archive size={17} />{t('アーカイブへ移す')}</button>}
    {onPrint && <button type="button" aria-label={t('{count}件を印刷', { count })} disabled={busy} onClick={onPrint}><Printer size={17} />{t('印刷')}</button>}
    <button type="button" aria-label={t('{count}件を削除', { count })} disabled={busy} onClick={() => void run(onDelete)}><Trash2 size={17} />{t('削除')}</button>
    <button type="button" disabled={busy} onClick={onClear}>{t('選択を外す')}</button>
    {error && <span role="alert">{error}</span>}
  </>
}
