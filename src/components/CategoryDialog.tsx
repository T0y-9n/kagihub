import { useRef, useState } from 'react'
import { X } from 'lucide-react'
import { applyCategoryChoices, otherCompany, planCategories, suggestCategory, suggestedFolder, type CategoryChoice } from '../features/vault/categories'
import { displayPath, type SpaceKind, type VaultEntry } from '../features/vault/types'
import { t } from '../i18n'

interface Props {
  entries: VaultEntry[]
  space: SpaceKind
  onlyIds?: ReadonlySet<string>
  onSave: (next: VaultEntry[]) => Promise<void>
  onClose: () => void
}

export function CategoryDialog({ entries, space, onlyIds, onSave, onClose }: Props) {
  const [source] = useState(entries)
  const [plan] = useState(() => planCategories(entries, space))
  const [choices, setChoices] = useState<Record<string, CategoryChoice>>({})
  const [page, setPage] = useState(0)
  const [busy, setBusy] = useState(false)
  const saving = useRef(false)
  const [error, setError] = useState('')
  const stale = entries !== source
  const logins = entries.filter(entry => entry.kind === 'login' && entry.space === space && (!onlyIds || onlyIds.has(entry.id)))
  const perPage = 25
  const pageCount = Math.ceil(logins.length / perPage)
  const folderIds = new Set(entries.filter(entry => entry.kind === 'group' && entry.space === space).map(entry => entry.id))
  const newFolders = plan.owners.flatMap(owner => [owner, ...owner.categories]).filter(folder => !folderIds.has(folder.id)).length
  const setChoice = (id: string, choice?: CategoryChoice) => setChoices(current => {
    const next = { ...current }
    if (choice) next[id] = choice
    else delete next[id]
    return next
  })

  const save = async () => {
    if (stale || saving.current) return
    saving.current = true
    setBusy(true)
    try { await onSave(applyCategoryChoices(entries, space, plan, Object.values(choices), newFolders > 0)) }
    catch { setError(t('分類を保存できませんでした。金庫と選択内容を確認してください。')) }
    finally { saving.current = false; setBusy(false) }
  }

  return <div className="modal-backdrop"><section className="modal category-dialog" role="dialog" aria-modal="true" aria-labelledby="category-heading">
    <div className="modal-header"><h2 id="category-heading">{t('持ち主と種類で分類する')}</h2>
      <button type="button" className="icon-button" data-escape-closes onClick={onClose} disabled={busy} aria-label={t('閉じる')}><X /></button></div>
    <p>{space === 'shared' ? t('共有の金庫で、分類するログインの持ち主を選んでください。種類の候補はサイト名とURLから端末内で作ります。') : t('個人の金庫で、分類するログインの持ち主を選んでください。種類の候補はサイト名とURLから端末内で作ります。')}</p>
    <details><summary>{t('分類先の一覧')}{newFolders > 0 && t('（新しいフォルダー {newFolders}件）', { newFolders })}</summary>
      <ul>{plan.owners.map(owner => <li key={owner.id}><strong>{owner.title}</strong>{' '}{owner.categories.map(item => item.title).join(t('、'))}</li>)}</ul>
      <p>{t('作成後はフォルダーと項目でフォルダーを選び、編集から名前や置き場所を変えられます。「＋」で分類先を追加できます。')}</p></details>
    {pageCount > 1 && <nav className="modal-actions" aria-label={t('分類する項目のページ')}>
      <button type="button" className="secondary" disabled={busy || page === 0} onClick={() => setPage(page - 1)}>{t('前へ')}</button>
      <span>{t('{page} / {pageCount}ページ', { page: page + 1, pageCount })}</span>
      <button type="button" className="secondary" disabled={busy || page + 1 >= pageCount} onClick={() => setPage(page + 1)}>{t('次へ')}</button>
    </nav>}
    <div className="category-rows">{logins.slice(page * perPage, (page + 1) * perPage).map(entry => {
      const choice = choices[entry.id]
      const owner = plan.owners.find(item => item.id === choice?.folderId || item.categories.some(folder => folder.id === choice?.folderId))
      const suggested = suggestCategory(entry.title, entry.url)
      const other = owner && otherCompany(plan, owner)
      const existingPath = entry.parentId && displayPath(entries, entry.parentId)
      let host: string | undefined
      try { host = new URL(entry.url).hostname } catch { /* The URL is optional. */ }
      return <fieldset key={entry.id} disabled={busy} className="category-row"><legend>{entry.title}</legend>
        {host && <small>{host}</small>}
        <p>{t('現在地：{path}', { path: existingPath || t('フォルダーなし') })}{suggested && t('　種類の候補：{suggested}', { suggested })}</p>
        <label>{t('持ち主')}<select value={owner?.id ?? ''} onChange={event => {
          const nextOwner = plan.owners.find(item => item.id === event.target.value)
          if (!nextOwner) { setChoice(entry.id); return }
          const proposed = suggestedFolder(nextOwner, suggested)
          const previous = nextOwner.categories.find(folder => folder.id === entry.parentId)
          setChoice(entry.id, { entryId: entry.id, folderId: previous?.id ?? proposed?.id ?? nextOwner.id,
            referenceId: entry.parentId === previous?.id ? entry.referenceCategoryId : undefined })
        }}><option value="">{t('今回は変更しない')}</option>{plan.owners.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}</select></label>
        {choice && owner && <label>{t('種類')}<select value={choice.folderId} onChange={event => setChoice(entry.id, { ...choice, folderId: event.target.value })}>
          <option value={owner.id}>{t('種類を決めず持ち主の直下に置く')}</option>
          {owner.categories.map(folder => <option key={folder.id} value={folder.id}>{folder.title}</option>)}</select></label>}
        {choice && other && <label>{t('{title}からも参照', { title: other.title })}<select value={choice.referenceId ?? ''} onChange={event => setChoice(entry.id, { ...choice, referenceId: event.target.value || undefined })}>
          <option value="">{t('参照を置かない')}</option><option value={other.id}>{t('{title}の直下', { title: other.title })}</option>
          {other.categories.map(folder => <option key={folder.id} value={folder.id}>{folder.title}</option>)}</select></label>}
      </fieldset>
    })}</div>
    {(stale || error) && <p role="alert" className="form-error">{stale ? t('金庫が更新されました。画面を開き直してください。') : error}</p>}
    <div className="modal-actions"><button type="button" className="secondary" onClick={onClose} disabled={busy}>{t('キャンセル')}</button>
      <button type="button" className="primary" onClick={() => void save()} disabled={busy || stale || (!Object.keys(choices).length && !newFolders)}>
        {busy ? t('保存中…') : Object.keys(choices).length ? (newFolders ? t('{count}件を分類してフォルダーを作成', { count: Object.keys(choices).length }) : t('{count}件を分類する', { count: Object.keys(choices).length })) : t('分類用フォルダーを作成する')}</button></div>
  </section></div>
}
