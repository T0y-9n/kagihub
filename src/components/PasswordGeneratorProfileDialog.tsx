import { failureText } from '../i18n/failureText'
import { Check, Trash2, X } from 'lucide-react'
import { useEffect, useRef, useState, type RefObject } from 'react'
import { createPortal } from 'react-dom'
import { STANDARD_GENERATOR_PROFILE_ID, type PasswordGeneratorProfileState } from '../features/security/passwordGeneratorProfiles'
import { t } from '../i18n/index.ts'

function useDialogOpening(onClose: () => void, firstControl: RefObject<HTMLElement | null>, dialog: RefObject<HTMLElement | null>): void {
  // A caller may pass a new function on every render; running the effect again would pull the focus back to the first control.
  const close = useRef(onClose)
  useEffect(() => { close.current = onClose }, [onClose])
  useEffect(() => {
    firstControl.current?.focus()
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') { close.current(); return }
      if (event.key !== 'Tab') return
      const controls = [...(dialog.current?.querySelectorAll<HTMLElement>('button:not(:disabled), input:not(:disabled), select:not(:disabled), [tabindex]:not([tabindex="-1"])') ?? [])]
      if (controls.length === 0) return
      const first = controls[0]
      const last = controls.at(-1)
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus() }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus() }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [dialog, firstControl])
}

export function PasswordGeneratorProfileSaveDialog({ onSave, onClose }: { onSave: (name: string) => void; onClose: () => void }) {
  const [name, setName] = useState('')
  const [error, setError] = useState('')
  const input = useRef<HTMLInputElement>(null)
  const dialog = useRef<HTMLElement>(null)
  useDialogOpening(onClose, input, dialog)
  const submit = () => {
    try { onSave(name) }
    catch (reason) { setError(failureText(reason, t('型を保存できませんでした'))) }
  }
  const content = <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}>
    <section ref={dialog} className="modal generator-profile-dialog" role="dialog" aria-modal="true" aria-label={t('生成の型として残す')}>
      <div className="modal-header"><div><span className="eyebrow">{t('端末の設定')}</span><h2>{t('生成の型として残す')}</h2></div>
        <button type="button" className="icon-button" onClick={onClose} aria-label={t('生成の型の保存を閉じる')}><X /></button></div>
      <label>{t('型の名前')}<input ref={input} value={name} maxLength={40} onChange={(event) => { setName(event.target.value); setError('') }}
        onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); event.stopPropagation(); submit() } }} /></label>
      <p className="dialog-lead">{t('今の作り方と長さだけをこの端末に残します。作った値は残しません。')}</p>
      {error && <p className="form-error" role="alert">{error}</p>}
      <div className="modal-actions"><button type="button" className="secondary" onClick={onClose}>{t('やめる')}</button>
        <button type="button" className="primary" onClick={submit}><Check size={16} />{t('この名前で残す')}</button></div>
    </section>
  </div>
  return typeof document === 'undefined' ? content : createPortal(content, document.body)
}

export function PasswordGeneratorProfileDialog({ state, onRename, onDelete, onSetDefault, onClose }: {
  state: PasswordGeneratorProfileState
  onRename: (id: string, name: string) => void
  onDelete: (id: string) => void
  onSetDefault: (id: string) => void
  onClose: () => void
}) {
  const [names, setNames] = useState(() => Object.fromEntries(state.profiles.map(profile => [profile.id, profile.name])))
  const [deletingId, setDeletingId] = useState('')
  const [error, setError] = useState('')
  const closeButton = useRef<HTMLButtonElement>(null)
  const dialog = useRef<HTMLElement>(null)
  useDialogOpening(onClose, closeButton, dialog)
  const run = (action: () => void) => {
    try { action(); setError('') }
    catch (reason) { setError(failureText(reason, t('型を変更できませんでした'))) }
  }
  const content = <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}>
    <section ref={dialog} className="modal generator-profile-dialog" role="dialog" aria-modal="true" aria-label={t('生成の型を管理')}>
      <div className="modal-header"><div><span className="eyebrow">{t('端末の設定')}</span><h2>{t('生成の型を管理')}</h2></div>
        <button ref={closeButton} type="button" className="icon-button" onClick={onClose} aria-label={t('生成の型の管理を閉じる')}><X /></button></div>
      <p className="dialog-lead">{t('既定にした型は、次に生成器を開いた時から使われます。標準は名前を変えたり削除したりできません。')}</p>
      <ul className="generator-profile-list">
        {state.profiles.map(profile => <li key={profile.id}>
          <div className="generator-profile-name">
            {profile.id === STANDARD_GENERATOR_PROFILE_ID ? <strong>{t('標準')}</strong> : <label>
              <span>{t('名前')}</span><input value={names[profile.id] ?? profile.name} maxLength={40} aria-label={t('「{name}」の名前', { name: profile.id === STANDARD_GENERATOR_PROFILE_ID ? t(profile.name) : profile.name })}
                onChange={(event) => setNames(previous => ({ ...previous, [profile.id]: event.target.value }))}
                onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); event.stopPropagation(); run(() => onRename(profile.id, names[profile.id] ?? profile.name)) } }} /></label>}
            {state.defaultProfileId === profile.id && <span className="entry-tag">{t('既定')}</span>}
          </div>
          {profile.id === STANDARD_GENERATOR_PROFILE_ID ? <span className="generator-profile-locked">{t('消せません')}</span> : <div className="generator-profile-row-actions">
            <button type="button" className="text-button" onClick={() => run(() => onRename(profile.id, names[profile.id] ?? profile.name))}
              aria-label={t('「{name}」の名前を変更', { name: profile.id === STANDARD_GENERATOR_PROFILE_ID ? t(profile.name) : profile.name })}>{t('名前を変更')}</button>
            <button type="button" className="text-button" disabled={state.defaultProfileId === profile.id}
              onClick={() => run(() => onSetDefault(profile.id))} aria-label={t('「{name}」を既定にする', { name: profile.id === STANDARD_GENERATOR_PROFILE_ID ? t(profile.name) : profile.name })}>{t('既定にする')}</button>
            {deletingId === profile.id ? <>
              <span className="generator-profile-delete-note">{t('元に戻せません')}</span>
              <button type="button" className="text-button" onClick={() => setDeletingId('')} aria-label={t('「{name}」の削除をやめる', { name: profile.id === STANDARD_GENERATOR_PROFILE_ID ? t(profile.name) : profile.name })}>{t('やめる')}</button>
              <button type="button" className="danger-text-button" onClick={() => run(() => { onDelete(profile.id); setDeletingId('') })}
                aria-label={t('「{name}」を削除する', { name: profile.id === STANDARD_GENERATOR_PROFILE_ID ? t(profile.name) : profile.name })}>{t('削除する')}</button>
            </> : <button type="button" className="danger-text-button" onClick={() => setDeletingId(profile.id)}
              aria-label={t('「{name}」を削除', { name: profile.id === STANDARD_GENERATOR_PROFILE_ID ? t(profile.name) : profile.name })}><Trash2 size={14} />{t('削除')}</button>}
          </div>}
        </li>)}
      </ul>
      {error && <p className="form-error" role="alert">{error}</p>}
      <div className="modal-actions"><button type="button" className="secondary" onClick={onClose}>{t('閉じる')}</button></div>
    </section>
  </div>
  return typeof document === 'undefined' ? content : createPortal(content, document.body)
}
