import { confirmAction } from '../core/confirmAction'
import { ClipboardCopy, Eye, EyeOff, History, Trash2, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { GeneratedPasswordHistoryItem } from '../core'
import { copySecret, currentClipboardClearSeconds } from '../features/security/clipboardGuard'
import { clipboardClearPhrase } from '../features/security/clipboardClearDelay'
import { getFormatLocale, t } from '../i18n/index.ts'

export function GeneratedPasswordHistoryDialog({ items, onDelete, onClear, onClose }: {
  items: GeneratedPasswordHistoryItem[]
  onDelete: (id: string) => Promise<void>
  onClear: () => Promise<void>
  onClose: () => void
}) {
  const [selectedId, setSelectedId] = useState(items[0]?.id ?? '')
  const [visible, setVisible] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const first = useRef<HTMLButtonElement>(null)
  const closeButton = useRef<HTMLButtonElement>(null)
  const dialog = useRef<HTMLElement>(null)
  const selected = items.find((item) => item.id === selectedId) ?? items[0]
  const selectedIndex = selected ? items.indexOf(selected) : -1

  useEffect(() => {
    ;(first.current ?? closeButton.current)?.focus()
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') { onClose(); return }
      if (event.key !== 'Tab') return
      const focusable = [...(dialog.current?.querySelectorAll<HTMLElement>('button:not(:disabled), [href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])') ?? [])]
      if (focusable.length === 0) { event.preventDefault(); return }
      const current = document.activeElement
      const firstElement = focusable[0]!
      const lastElement = focusable.at(-1)!
      if (event.shiftKey && current === firstElement) { event.preventDefault(); lastElement.focus() }
      else if (!event.shiftKey && current === lastElement) { event.preventDefault(); firstElement.focus() }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [onClose])

  useEffect(() => {
    if (!visible) return
    const timer = window.setTimeout(() => setVisible(false), 15_000)
    return () => window.clearTimeout(timer)
  }, [visible, selectedId])

  useEffect(() => {
    if (selectedId && !items.some((item) => item.id === selectedId)) {
      setSelectedId(items[0]?.id ?? '')
      setVisible(false)
    }
  }, [items, selectedId])

  const copy = async () => {
    if (!selected || busy) return
    setBusy(true); setMessage('')
    try { await copySecret(selected.value); setMessage(t('コピーしました。クリップボードから{value}。', { value: clipboardClearPhrase(currentClipboardClearSeconds()) })) }
    catch { setMessage(t('コピーできませんでした。')) }
    finally { setBusy(false) }
  }

  const remove = async () => {
    if (!selected || busy || !await confirmAction(t('この生成履歴を削除しますか？ 削除すると元に戻せません。'))) return
    setBusy(true); setMessage('')
    try { await onDelete(selected.id) }
    catch { setMessage(t('削除できませんでした。金庫を開き直してお試しください。')) }
    finally { setBusy(false) }
  }

  const clear = async () => {
    if (items.length === 0 || busy || !await confirmAction(t('生成履歴{count}件をすべて削除しますか？ 削除すると元に戻せません。', { count: items.length }))) return
    setBusy(true); setMessage('')
    try { await onClear() }
    catch { setMessage(t('すべて削除できませんでした。金庫を開き直してお試しください。')) }
    finally { setBusy(false) }
  }

  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}>
    <section ref={dialog} className="modal entry-history-dialog" role="dialog" aria-modal="true" aria-labelledby="generated-history-title">
      <div className="modal-header">
        <div><span className="eyebrow">{t('生成した値')}</span><h2 id="generated-history-title">{t('生成の履歴')}</h2></div>
        <button ref={closeButton} type="button" className="icon-button" onClick={onClose} aria-label={t('生成の履歴を閉じる')}><X /></button>
      </div>
      <p className="dialog-lead">{t('使用またはコピーした最新50件を30日間、個人の暗号化金庫に保存します。削除した履歴は元に戻せません。')}</p>
      {items.length === 0 ? <div className="empty-state"><History size={24} /><p>{t('生成の履歴はありません')}</p></div> : <div className="entry-history-layout">
        <ul className="entry-history-list" role="list" aria-label={t('生成した値')}>
          {items.map((item, index) => <li key={item.id}><button ref={index === 0 ? first : undefined} type="button"
            className={selected?.id === item.id ? 'active' : ''} aria-pressed={selected?.id === item.id}
            aria-label={t('履歴{value}件目、{value2}を選ぶ', { value: index + 1, value2: item.entryTitle || item.entryUrl || t('項目未指定') })}
            onClick={() => { setSelectedId(item.id); setVisible(false); setMessage('') }}>
            <strong>{item.entryTitle || t('項目未指定')}</strong><span>{new Date(item.generatedAt).toLocaleString(getFormatLocale())}</span>
          </button></li>)}
        </ul>
        {selected && <section className="entry-history-preview" aria-label={t('履歴{value}件目の内容', { value: selectedIndex + 1 })}>
          <h3>{selected.entryTitle || t('項目未指定')}</h3>
          <p>{selected.entryUrl || t('サイト未設定')}</p>
          <div className="entry-history-fields"><div className="entry-history-field"><span>{t('生成した値')}</span>
            <span className={!visible ? 'masked' : ''}>{visible ? selected.value : '••••••••••••••'}</span>
          </div></div>
          <div className="modal-actions">
            <button type="button" className="secondary" aria-label={t('履歴{value}件目の値を{value2}', { value: selectedIndex + 1, value2: visible ? t('隠す') : t('表示する') })}
              onClick={() => setVisible((shown) => !shown)}>{visible ? <EyeOff size={16} /> : <Eye size={16} />}{visible ? t('隠す') : t('表示する')}</button>
            <button type="button" className="secondary" aria-label={t('履歴{value}件目の値をコピー', { value: selectedIndex + 1 })} disabled={busy}
              onClick={() => void copy()}><ClipboardCopy size={16} />{t('コピー')}</button>
            <button type="button" className="danger-quiet" aria-label={t('履歴{value}件目を削除', { value: selectedIndex + 1 })} disabled={busy}
              onClick={() => void remove()}><Trash2 size={16} />{t('削除')}</button>
          </div>
        </section>}
      </div>}
      {message && <p role="status" className="dialog-notice">{message}</p>}
      <div className="modal-actions">
        <button type="button" className="danger-quiet" aria-label={t('生成の履歴をすべて削除')} disabled={busy || items.length === 0}
          onClick={() => void clear()}><Trash2 size={16} />{t('全部消す')}</button>
        <button type="button" className="secondary" onClick={onClose}>{t('閉じる')}</button>
      </div>
    </section>
  </div>
}
