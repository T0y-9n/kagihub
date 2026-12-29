import { failureText } from '../i18n/failureText'
import { confirmAction } from '../core/confirmAction'
import { ArrowDown, ArrowUp, Plus, Trash2, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import {
  activeItemTemplates,
  deleteItemTemplate,
  ITEM_TEMPLATE_ICON_OPTIONS,
  upsertItemTemplate,
  type ItemTemplateField,
  type ItemTemplateFieldType,
  type ItemTemplateInput,
  type ItemTemplateRecord,
} from '../features/vault/itemTemplates'
import type { SpaceKind } from '../features/vault/types'
import { t, tKey } from '../i18n/index.ts'

interface Props {
  space: SpaceKind
  records: ItemTemplateRecord[]
  initial?: ItemTemplateInput
  onChange?: (records: ItemTemplateRecord[]) => Promise<void>
  onClose?: () => void
}

const FIELD_TYPES: ReadonlyArray<{ value: ItemTemplateFieldType; label: string }> = [
  { value: 'text', label: tKey('文字') }, { value: 'secret', label: tKey('秘密') }, { value: 'url', label: 'URL' },
  { value: 'date', label: tKey('日付') }, { value: 'number', label: tKey('数値') }, { value: 'note', label: tKey('長いメモ') },
]

function newTemplate(): ItemTemplateInput {
  return { id: crypto.randomUUID(), name: '', icon: 'note', baseKind: 'login', fields: [] }
}

function editable(record: ItemTemplateRecord): ItemTemplateInput {
  const { updatedAt: _updatedAt, deletedAt: _deletedAt, ...input } = structuredClone(record)
  return input
}

/** Whether the draft differs from what was opened or last stored; leaving then drops typed work. */
export function templateDraftChanged(baseline: ItemTemplateInput, draft: ItemTemplateInput): boolean {
  return JSON.stringify(baseline) !== JSON.stringify(draft)
}

export function ItemTemplateManager({ space, records, initial, onChange, onClose }: Props) {
  const closeRef = useRef<() => void>(() => undefined)
  useEffect(() => {
    const closeOnEscape = (event: KeyboardEvent) => { if (event.key === 'Escape') closeRef.current() }
    window.addEventListener('keydown', closeOnEscape)
    return () => window.removeEventListener('keydown', closeOnEscape)
  }, [])
  const [working, setWorking] = useState(() => records.map(record => structuredClone(record)))
  const [draft, setDraft] = useState<ItemTemplateInput>(() => structuredClone(initial ?? (activeItemTemplates(records)[0] ? editable(activeItemTemplates(records)[0]!) : newTemplate())))
  const baseline = useRef(draft)
  const asking = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const active = activeItemTemplates(working)
  const existing = active.some(record => record.id === draft.id)
  /** Runs `next` at once, or after the person agrees to drop the unsaved draft. */
  const leaveDraft = async (next: () => void) => {
    if (asking.current) return
    asking.current = true
    try {
      if (templateDraftChanged(baseline.current, draft) && !await confirmAction(t('書きかけの型は保存されていません。破棄しますか？'))) return
      next()
    } finally { asking.current = false }
  }
  const openDraft = (next: ItemTemplateInput) => { baseline.current = next; setDraft(next) }
  const close = () => void leaveDraft(() => onClose?.())
  closeRef.current = close
  const updateField = (id: string, patch: Partial<ItemTemplateField>) => setDraft(current => ({ ...current,
    fields: current.fields.map(field => field.id === id ? { ...field, ...patch } : field) }))
  const moveField = (index: number, offset: -1 | 1) => setDraft(current => {
    const next = [...current.fields]
    const target = index + offset
    if (target < 0 || target >= next.length) return current
    ;[next[index], next[target]] = [next[target]!, next[index]!]
    return { ...current, fields: next }
  })
  const store = async () => {
    setBusy(true); setError('')
    try {
      const next = upsertItemTemplate(working, draft, new Date().toISOString())
      await onChange?.(next)
      setWorking(next)
      baseline.current = draft
    } catch (reason) {
      setError(failureText(reason, t('型を保存できませんでした。')))
    } finally { setBusy(false) }
  }
  const remove = async () => {
    if (!existing || !await confirmAction(t('型「{name}」を削除しますか？', { name: draft.name }))) return
    setBusy(true); setError('')
    try {
      const next = deleteItemTemplate(working, draft.id, new Date().toISOString())
      await onChange?.(next)
      setWorking(next)
      const remaining = activeItemTemplates(next)[0]
      openDraft(remaining ? editable(remaining) : newTemplate())
    } catch {
      setError(t('型を削除できませんでした。'))
    } finally { setBusy(false) }
  }
  return <div className="modal-backdrop item-template-backdrop" role="presentation"
    onMouseDown={event => { if (event.target === event.currentTarget) close() }}>
    <section className="modal item-template-manager" role="dialog" aria-modal="true" aria-labelledby="item-template-manager-title">
      <div className="modal-header"><div><span className="eyebrow">{t('自分の型')}</span><h2 id="item-template-manager-title">{space === 'shared' ? t('共有の型') : t('個人の型')}</h2></div>
        <button type="button" className="icon-button" aria-label={t('型の管理を閉じる')} onClick={close}><X /></button></div>
      <div className="item-template-manager-body">
        <aside className="item-template-list" aria-label={t('保存済みの型')}>
          <button type="button" className="secondary" onClick={() => void leaveDraft(() => openDraft(newTemplate()))}><Plus size={16} />{t('新しい型')}</button>
          {active.map(record => <button type="button" key={record.id} aria-pressed={record.id === draft.id}
            className={record.id === draft.id ? 'active' : ''} onClick={() => void leaveDraft(() => openDraft(editable(record)))}>{record.name}</button>)}
        </aside>
        <div className="item-template-editor">
          <div className="item-template-basics">
            <label>{t('型の名前')}<input autoFocus maxLength={80} value={draft.name} onChange={event => setDraft(current => ({ ...current, name: event.target.value }))} /></label>
            <label>{t('図柄')}<select value={draft.icon} onChange={event => setDraft(current => ({ ...current, icon: event.target.value as ItemTemplateInput['icon'] }))}>
              {ITEM_TEMPLATE_ICON_OPTIONS.map(option => <option value={option.id} key={option.id}>{t(option.label)}</option>)}</select></label>
            <label>{t('基にする項目')}<select value={draft.baseKind} onChange={event => setDraft(current => ({ ...current, baseKind: event.target.value as ItemTemplateInput['baseKind'] }))}>
              <option value="login">{t('ログイン情報')}</option><option value="note">{t('秘密のメモ')}</option></select></label>
          </div>
          <div className="item-template-fields">
            <div className="item-template-fields-heading"><h3>{t('欄の並び')}</h3><button type="button" className="secondary" onClick={() => setDraft(current => ({ ...current, fields: [...current.fields,
              { id: crypto.randomUUID(), label: '', type: 'text', sensitive: false, autofill: false }] }))}><Plus size={16} />{t('欄を足す')}</button></div>
            {draft.fields.map((field, index) => <div className="item-template-field" key={field.id}>
              <label>{t('欄名')}<input maxLength={80} value={field.label} onChange={event => updateField(field.id, { label: event.target.value })} /></label>
              <label>{t('種類')}<select value={field.type} onChange={event => updateField(field.id, { type: event.target.value as ItemTemplateFieldType })}>
                {FIELD_TYPES.map(type => <option value={type.value} key={type.value}>{t(type.label)}</option>)}</select></label>
              <label className="checkbox"><input type="checkbox" checked={field.sensitive} onChange={event => updateField(field.id, { sensitive: event.target.checked })} />{t('伏せる')}</label>
              <label className="checkbox"><input type="checkbox" checked={field.autofill} onChange={event => updateField(field.id, { autofill: event.target.checked })} />{t('自動入力に使う')}</label>
              <div className="item-template-field-actions">
                <button type="button" className="icon-button" disabled={index === 0} aria-label={t('{value}を上へ', { value: field.label || t('欄') })}
                  onClick={() => moveField(index, -1)}><ArrowUp size={16} /></button>
                <button type="button" className="icon-button" disabled={index === draft.fields.length - 1} aria-label={t('{value}を下へ', { value: field.label || t('欄') })}
                  onClick={() => moveField(index, 1)}><ArrowDown size={16} /></button>
                <button type="button" className="icon-button danger" aria-label={t('{value}を削除', { value: field.label || t('欄') })}
                  onClick={() => setDraft(current => ({ ...current, fields: current.fields.filter(item => item.id !== field.id) }))}><Trash2 size={16} /></button>
              </div>
            </div>)}
          </div>
          {error && <p className="form-error" role="alert">{error}</p>}
        </div>
      </div>
      <div className="modal-actions"><button type="button" className="danger-text" disabled={!existing || busy} onClick={() => void remove()}>{t('型を削除')}</button>
        <button type="button" className="secondary" onClick={close}>{t('閉じる')}</button><button type="button" className="primary" disabled={busy} onClick={() => void store()}>{t('型を保存')}</button></div>
    </section>
  </div>
}
