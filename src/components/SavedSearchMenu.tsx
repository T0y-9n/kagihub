import { failureText } from '../i18n/failureText'
import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import { ArrowDown, ArrowUp, Bookmark, Trash2 } from 'lucide-react'
import {
  SAVED_SEARCH_LIMIT,
  addSavedSearch,
  moveSavedSearch,
  removeSavedSearch,
  renameSavedSearch,
  type SavedSearch,
} from '../features/vault/savedSearches'
import { t } from '../i18n'

export interface SavedSearchStore {
  read: () => Promise<SavedSearch[]>
  /** Persist the whole list and return what was actually stored. */
  save: (next: SavedSearch[]) => Promise<SavedSearch[]>
}

interface PanelProps {
  searches: readonly SavedSearch[]
  query: string
  organizing: boolean
  busy?: boolean
  error?: string
  onApply: (query: string) => void
  onSave: (name: string) => void
  onRename: (id: string, name: string) => void
  onRemove: (id: string) => void
  onMove: (id: string, direction: -1 | 1) => void
  onToggleOrganize: () => void
}

/** The popover body: apply a saved search, save the current query, or organize the list. */
export function SavedSearchPanel({ searches, query, organizing, busy = false, error, onApply, onSave, onRename, onRemove, onMove, onToggleOrganize }: PanelProps) {
  const full = searches.length >= SAVED_SEARCH_LIMIT
  const canSave = !busy && !full && query.trim() !== ''
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!canSave) return
    const form = event.currentTarget
    onSave(String(new FormData(form).get('name') ?? ''))
    form.reset()
  }
  const commitRename = (item: SavedSearch, value: string) => {
    if (value.trim() && value.trim() !== item.name) onRename(item.id, value)
  }
  const renameKey = (event: KeyboardEvent<HTMLInputElement>, item: SavedSearch) => {
    if (event.key === 'Enter') { event.preventDefault(); commitRename(item, event.currentTarget.value) }
  }
  return <div className="saved-search-panel">
    <div className="saved-search-heading"><strong>{t('保存した検索')}</strong>
      {searches.length > 0 && <button type="button" onClick={onToggleOrganize} disabled={busy}>{organizing ? t('整理を終える') : t('整理')}</button>}</div>
    {searches.length === 0 ? <p className="saved-search-empty">{t('まだありません。検索の欄に語を入れて保存できます。')}</p>
      : <ul className="saved-search-list" aria-label={t('保存した検索の一覧')}>
        {searches.map((item, index) => <li key={item.id}>
          {organizing ? <>
            <input defaultValue={item.name} aria-label={t('「{name}」の名前', { name: item.name })} disabled={busy} maxLength={60}
              onBlur={event => commitRename(item, event.currentTarget.value)} onKeyDown={event => renameKey(event, item)} />
            <button type="button" aria-label={t('「{name}」を上へ', { name: item.name })} title={t('上へ')} disabled={busy || index === 0} onClick={() => onMove(item.id, -1)}><ArrowUp size={14} /></button>
            <button type="button" aria-label={t('「{name}」を下へ', { name: item.name })} title={t('下へ')} disabled={busy || index === searches.length - 1} onClick={() => onMove(item.id, 1)}><ArrowDown size={14} /></button>
            <button type="button" aria-label={t('「{name}」を削除', { name: item.name })} title={t('削除')} disabled={busy} onClick={() => onRemove(item.id)}><Trash2 size={14} /></button>
          </> : <button type="button" className="saved-search-apply" aria-label={t('保存した検索「{name}」を使う', { name: item.name })} title={item.query}
            onClick={() => onApply(item.query)}><span>{item.name}</span><small>{item.query}</small></button>}
        </li>)}
      </ul>}
    {!organizing && <form className="saved-search-save" onSubmit={submit}>
      <input name="name" placeholder={query.trim() ? t('名前 (空なら検索の語)') : t('検索の欄が空です')} aria-label={t('保存する名前')} maxLength={60} disabled={!canSave} />
      <button type="submit" disabled={!canSave}>{t('今の検索を保存')}</button>
    </form>}
    {full && !organizing && <p className="saved-search-note">{t('保存できるのは {SAVED_SEARCH_LIMIT} 件までです。', { SAVED_SEARCH_LIMIT })}</p>}
    {error && <p className="saved-search-error" role="alert">{error}</p>}
  </div>
}

interface MenuProps {
  query: string
  onApply: (query: string) => void
  store: SavedSearchStore
}

/** One small button inside the search box that opens the saved-search popover. */
export function SavedSearchMenu({ query, onApply, store }: MenuProps) {
  const [open, setOpen] = useState(false)
  const [searches, setSearches] = useState<SavedSearch[]>([])
  const [organizing, setOrganizing] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const root = useRef<HTMLDivElement>(null)
  const toggle = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    if (!open) return
    let alive = true
    setError(undefined)
    store.read().then(list => { if (alive) setSearches(list) })
      .catch(() => { if (alive) setError(t('保存した検索を読めませんでした。')) })
    const outside = (event: MouseEvent) => { if (!root.current?.contains(event.target as Node)) setOpen(false) }
    document.addEventListener('mousedown', outside)
    return () => { alive = false; document.removeEventListener('mousedown', outside) }
    // The store reads from the live session; reopening is what refreshes it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  const close = () => { setOpen(false); setOrganizing(false); toggle.current?.focus() }
  const change = async (next: () => SavedSearch[]) => {
    setBusy(true); setError(undefined)
    try { setSearches(await store.save(next())) }
    catch (reason) { setError(failureText(reason, t('保存できませんでした。'))) }
    finally { setBusy(false) }
  }

  return <div className="saved-search-menu" ref={root} onKeyDown={event => { if (event.key === 'Escape' && open) { event.stopPropagation(); close() } }}>
    <button ref={toggle} type="button" aria-label={t('保存した検索')} title={t('保存した検索')} aria-haspopup="dialog" aria-expanded={open}
      onClick={() => (open ? close() : setOpen(true))}><Bookmark size={16} /></button>
    {open && <div className="saved-search-popover" role="dialog" aria-label={t('保存した検索')}>
      <SavedSearchPanel searches={searches} query={query} organizing={organizing} busy={busy} error={error}
        onApply={value => { onApply(value); close() }}
        onSave={name => void change(() => addSavedSearch(searches, name, query))}
        onRename={(id, name) => void change(() => renameSavedSearch(searches, id, name))}
        onRemove={id => void change(() => removeSavedSearch(searches, id))}
        onMove={(id, direction) => void change(() => moveSavedSearch(searches, id, direction))}
        onToggleOrganize={() => setOrganizing(value => !value)} />
    </div>}
  </div>
}
