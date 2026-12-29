import { failureText } from '../i18n/failureText'
import { useEffect, useMemo, useState } from 'react'
import { Pencil, Trash2, X } from 'lucide-react'
import { ENTRY_COLORS, entryColorDefinition } from '../features/vault/entryColor'
import { tagRenamePreview, type EntryTagCount, type EntryTagRenamePreview } from '../features/vault/entryTags'
import { flattenTagTree, tagTreeFromCounts } from '../features/vault/tagTree'
import { t } from '../i18n/index.ts'

type PendingChange =
  | ({ kind: 'rename'; source: string; requested: string } & EntryTagRenamePreview)
  | { kind: 'remove'; source: string; affected: number }

export function TagManagerDialog({ tags, canEdit, tagColor, onColor, onRename, onRemove, onClose }: {
  tags: readonly EntryTagCount[]
  canEdit: boolean
  /** The color id of a tag, if it has one. */
  tagColor?: (tag: string) => string | undefined
  /** Colors are the person's own (personal settings), so they stay open without write permission. */
  onColor?: (tag: string, color: string | null) => Promise<void>
  onRename: (source: string, next: string) => Promise<void>
  onRemove: (source: string) => Promise<void>
  onClose: () => void
}) {
  const [editing, setEditing] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [pending, setPending] = useState<PendingChange | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // Nested tags ("parent/child") are listed under their parent, including a parent no item carries by itself.
  const rows = useMemo(() => flattenTagTree(tagTreeFromCounts(tags)), [tags])

  useEffect(() => {
    if (editing && !rows.some(({ node }) => node.path === editing)) { setEditing(null); setPending(null) }
  }, [editing, rows])

  const beginRename = (label: string) => { setEditing(label); setName(label); setPending(null); setError(null) }
  const reviewRename = (source: string) => {
    try { setPending({ kind: 'rename', source, requested: name, ...tagRenamePreview(tags, source, name) }); setError(null) }
    catch (cause) { setError(failureText(cause, t('タグの名前を確認できませんでした。'))) }
  }
  const applyPending = async () => {
    if (!pending || busy) return
    setBusy(true); setError(null)
    try {
      if (pending.kind === 'rename') await onRename(pending.source, pending.requested)
      else await onRemove(pending.source)
      setEditing(null); setPending(null)
    } catch (cause) {
      setError(failureText(cause, t('タグを保存できませんでした。')))
    } finally { setBusy(false) }
  }
  const chooseColor = async (tag: string, color: string) => {
    if (!onColor || busy) return
    setBusy(true); setError(null)
    try { await onColor(tag, color || null) }
    catch (cause) { setError(failureText(cause, t('タグの色を保存できませんでした。'))) }
    finally { setBusy(false) }
  }

  return <div className="modal-backdrop" role="presentation">
    <section className="modal tag-manager-dialog" role="dialog" aria-modal="true" aria-labelledby="tag-manager-title">
      <div className="modal-header"><div><span className="eyebrow">{t('今の金庫')}</span><h2 id="tag-manager-title">{t('タグの整理')}</h2></div>
        <button type="button" className="icon-button" data-escape-closes aria-label={t('タグの整理を閉じる')} onClick={onClose}><X /></button></div>
      <p className="dialog-lead">{t('名前を変えると、この金庫のアーカイブを含む全項目へまとめて反映します。「仕事/顧客」のように / で区切ると入れ子になり、親の名前を変えると下のタグも変わります。色は自分の画面だけに付きます。')}</p>
      {!canEdit && <p className="tag-manager-permission" role="status">{t('共有のタグを変える権限がありません。')}</p>}
      <ul className="tag-manager-list" aria-label={t('タグの一覧')}>
        {rows.map(({ node, depth }) => {
          const tag = node.path
          const below = flattenTagTree(node.children).length
          const color = tagColor?.(tag)
          const hex = entryColorDefinition(color)?.hex
          return <li key={node.key} style={depth ? { marginInlineStart: `${depth * 1.25}rem` } : undefined}>
            <div className="tag-manager-name">
              <strong title={tag}>{hex && <span className="tag-color-dot" aria-hidden="true" style={{ background: hex }} />}{depth ? node.name : tag}</strong>
              <span>{t('{ownCount}件{value}', { ownCount: node.ownCount, value: below > 0 ? t('・下のタグ {below}個', { below }) : '' })}</span>
            </div>
            {editing === tag ? <form className="tag-manager-rename" onSubmit={(event) => { event.preventDefault(); reviewRename(node.label ?? tag) }}>
              <label>{t('新しい名前')}<input value={name} maxLength={24} autoFocus onChange={(event) => setName(event.target.value)} /></label>
              <div><button type="button" className="secondary" onClick={() => { setEditing(null); setPending(null) }}>{t('戻る')}</button>
                <button type="submit" className="primary" disabled={busy}>{t('確かめる')}</button></div>
            </form> : <div className="tag-manager-actions">
              {onColor && <select className="tag-manager-color" aria-label={t('タグ「{tag}」の色', { tag })} value={color ?? ''} disabled={busy}
                onChange={(event) => void chooseColor(tag, event.target.value)}>
                <option value="">{t('色なし')}</option>
                {ENTRY_COLORS.map((choice) => <option key={choice.id} value={choice.id}>{t(choice.label)}</option>)}
              </select>}
              <button type="button" className="secondary" aria-label={t('タグ「{tag}」の名前を変える', { tag })} disabled={!canEdit || busy} onClick={() => beginRename(tag)}><Pencil size={15} />{t('名前を変える')}</button>
              {/* A parent known only by its children has nothing of its own to remove. */}
              <button type="button" className="danger-quiet" aria-label={t('タグ「{tag}」を外す', { tag })} disabled={!canEdit || busy || node.ownCount === 0}
                onClick={() => { setPending({ kind: 'remove', source: node.label ?? tag, affected: node.ownCount }); setEditing(null); setError(null) }}><Trash2 size={15} />{t('外す')}</button>
            </div>}
          </li>
        })}
      </ul>
      {pending && <div className="tag-manager-confirm" role="alertdialog" aria-labelledby="tag-change-confirmation">
        <strong id="tag-change-confirmation">{t('この変更を保存しますか？')}</strong>
        <p>{pending.kind === 'remove'
          ? t('{affected}件の項目から「{source}」を外します。項目と下の階層のタグは消しません。', { affected: pending.affected, source: pending.source })
          : pending.mergeCount !== undefined
            ? t('「{label}」にまとめます（変更する項目 {affected}件、まとめ先 {mergeCount}件）。', { label: pending.label, affected: pending.affected, mergeCount: pending.mergeCount })
            : t('{affected}件の項目で「{source}」を「{label}」に変えます。', { affected: pending.affected, source: pending.source, label: pending.label })}
          {pending.kind === 'rename' && pending.childTags ? t('下の階層のタグ {childTags}個も「{label}/…」に変わります。', { childTags: pending.childTags, label: pending.label }) : ''}</p>
        <div><button type="button" className="secondary" disabled={busy} onClick={() => setPending(null)}>{t('やめる')}</button>
          <button type="button" className={pending.kind === 'remove' ? 'danger-quiet' : 'primary'} disabled={busy} onClick={() => void applyPending()}>{busy ? t('保存中…') : pending.kind === 'remove' ? t('外す') : pending.mergeCount !== undefined ? t('まとめる') : t('名前を変える')}</button></div>
      </div>}
      {error && <p className="tag-manager-error" role="alert">{error}</p>}
      <div className="modal-actions"><button type="button" className="secondary" onClick={onClose} disabled={busy}>{t('閉じる')}</button></div>
    </section>
  </div>
}
