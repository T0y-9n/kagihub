import { Link2, Trash2 } from 'lucide-react'
import { useRef, useState } from 'react'
import { relatedItemCandidates } from '../features/vault/relatedItems'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { t } from '../i18n/index.ts'

export function RelatedItemsEditor({ entryId, space, allEntries, value, canEdit, onChange }: {
  entryId?: string
  space: SpaceKind
  allEntries: VaultEntry[]
  value: string[]
  canEdit: boolean
  onChange: (ids: string[]) => void
}) {
  const [query, setQuery] = useState('')
  const searchRef = useRef<HTMLInputElement>(null)
  const byId = new Map(allEntries.filter((entry) => entry.space === space).map((entry) => [entry.id, entry]))
  const candidates = relatedItemCandidates(allEntries, { id: entryId, space, relatedIds: value }, query).slice(0, 8)
  const remove = (id: string) => {
    onChange(value.filter((relatedId) => relatedId !== id))
    window.setTimeout(() => searchRef.current?.focus(), 0)
  }
  const add = (id: string) => {
    onChange([...value, id])
    setQuery('')
    window.setTimeout(() => searchRef.current?.focus(), 0)
  }
  return <section className="span-2 related-items-editor" aria-labelledby="related-items-editor-title">
    <h3 id="related-items-editor-title"><Link2 size={16} aria-hidden="true" />{t('関連する項目')}</h3>
    <p>{t('同じ金庫の項目をつなぎます。相手の詳細にも参照元が表示されます。')}</p>
    {value.length > 0 && <ul className="related-items-list" aria-label={t('選んだ関連する項目')}>{value.map((id, index) => {
      const target = byId.get(id)
      const title = target?.title ?? t('削除された項目')
      return <li key={id}><span><strong>{title}</strong>{target?.url && <small>{target.url}</small>}</span>
        {canEdit && <button type="button" className="remove-field" aria-label={t('{title}を関連する項目から外す（選択済み{value}件目）', { title, value: index + 1 })} onClick={() => remove(id)}><Trash2 size={16} aria-hidden="true" /></button>}
      </li>
    })}</ul>}
    {canEdit ? <>
      <label>{t('関連する項目を足す')}<input ref={searchRef} type="search" value={query}
        aria-label={t('関連する項目を名前またはURLで検索')} placeholder={t('項目名またはURL')}
        onChange={(event) => setQuery(event.target.value)} /></label>
      {query.trim() && <div className="related-search-results" role="list" aria-label={t('関連する項目の検索結果')}>
        {candidates.map((candidate, index) => <div role="listitem" key={candidate.id}><button type="button"
          aria-label={t('{title}を関連する項目に追加（検索結果{value}件目）', { title: candidate.title, value: index + 1 })} onClick={() => add(candidate.id)}>
          <span><strong>{candidate.title}</strong>{candidate.url && <small>{candidate.url}</small>}</span><span>{t('追加')}</span>
        </button></div>)}
        {candidates.length === 0 && <p role="status">{t('追加できる項目がありません')}</p>}
      </div>}
    </> : <p role="status" className="file-caption">{t('共有の項目を編集できる人だけ変更できます')}</p>}
  </section>
}
