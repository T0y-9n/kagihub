import { Keyboard, RotateCcw, X } from 'lucide-react'
import { useLayoutEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from 'react'
import {
  captureKeyboardShortcut,
  findKeyboardShortcutConflict,
  keyboardShortcutDescriptions,
  resetAllKeyboardShortcuts,
  resetKeyboardShortcut,
  updateKeyboardShortcut,
  type KeyboardShortcutAction,
  type KeyboardShortcutSettings,
} from '../features/shortcuts/keyboardShortcuts'
import { dialogFocusLoopTarget } from './dialogFocus'
import { SearchQueryHelp } from './SearchHelpMenu'
import { t } from '../i18n/index.ts'

interface Props {
  shortcuts: KeyboardShortcutSettings
  onChange: (shortcuts: KeyboardShortcutSettings) => void
  onClose: () => void
}

const FOCUSABLE_SELECTOR = 'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'

export function KeyboardShortcutsDialog({ shortcuts, onChange, onClose }: Props) {
  const dialog = useRef<HTMLElement>(null)
  const closeButton = useRef<HTMLButtonElement>(null)
  const changeButtons = useRef(new Map<KeyboardShortcutAction, HTMLButtonElement>())
  const [capturing, setCapturing] = useState<KeyboardShortcutAction | null>(null)
  const [captureError, setCaptureError] = useState<string | null>(null)
  const rows = keyboardShortcutDescriptions(shortcuts)
  const allDefault = rows.every(row => row.isDefault)

  useLayoutEffect(() => { closeButton.current?.focus() }, [])

  const focusChangeButton = (action: KeyboardShortcutAction) => {
    window.setTimeout(() => changeButtons.current.get(action)?.focus(), 0)
  }

  const stopCapture = () => {
    const action = capturing
    setCapturing(null)
    setCaptureError(null)
    if (action) focusChangeButton(action)
  }

  const handleKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (!capturing) {
      if (event.key === 'Tab') {
        const focusable = Array.from(dialog.current?.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR) ?? [])
        const targetIndex = dialogFocusLoopTarget(focusable.indexOf(document.activeElement as HTMLElement), focusable.length, event.shiftKey)
        if (targetIndex !== null) {
          event.preventDefault()
          focusable[targetIndex]?.focus()
        }
        return
      }
      if (event.key === 'Escape') onClose()
      return
    }
    event.preventDefault()
    event.stopPropagation()
    if (event.key === 'Escape') {
      stopCapture()
      return
    }
    const captured = captureKeyboardShortcut(event)
    if (captured.status === 'ignored') return
    if (captured.status === 'rejected') {
      setCaptureError(captured.reason)
      return
    }
    const conflict = findKeyboardShortcutConflict(shortcuts, capturing, captured.binding)
    if (conflict) {
      setCaptureError(t('「{description}」と重なっています。別のキーを押してください。', { description: conflict.description }))
      return
    }
    const action = capturing
    onChange(updateKeyboardShortcut(shortcuts, action, captured.binding))
    setCapturing(null)
    setCaptureError(null)
    focusChangeButton(action)
  }

  return <div
    className="modal-backdrop"
    onKeyDown={handleKeyDown}
    onMouseDown={(event) => {
      // While a key is awaited, clicking plain text would take the focus out of the window and drop the key.
      if (capturing && event.target instanceof Element && !event.target.closest('button')) event.preventDefault()
    }}
    onClick={(event) => { if (event.target === event.currentTarget) onClose() }}
  >
    <section ref={dialog} className="modal shortcuts-dialog" role="dialog" aria-modal="true" aria-labelledby="shortcuts-title">
      <div className="modal-header"><div><span className="eyebrow"><Keyboard size={15} />{t('キーボード')}</span><h2 id="shortcuts-title">{t('キーボードの近道')}</h2></div>
        <button ref={closeButton} type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
      <p className="dialog-lead">{t('変更はこの端末だけに保存されます。いつでも一つずつ、またはすべて元に戻せます。')}</p>
      <dl className="shortcut-list">{rows.map(shortcut => <div key={shortcut.action}>
        <dt><kbd>{shortcut.keys}</kbd></dt>
        <dd>
          <span className="shortcut-description">{shortcut.description}</span>
          <span className="shortcut-actions">
            <button
              ref={(button) => { if (button) changeButtons.current.set(shortcut.action, button); else changeButtons.current.delete(shortcut.action) }}
              type="button"
              className="secondary"
              aria-label={t('{description}の近道を変える', { description: shortcut.description })}
              onClick={() => { setCapturing(shortcut.action); setCaptureError(null) }}
            >{capturing === shortcut.action ? t('入力待ち') : t('変える')}</button>
            <button
              type="button"
              className="secondary"
              disabled={shortcut.isDefault}
              aria-label={t('{description}の近道を既定に戻す', { description: shortcut.description })}
              onClick={() => {
                onChange(resetKeyboardShortcut(shortcuts, shortcut.action))
                if (capturing === shortcut.action) stopCapture()
              }}
            ><RotateCcw size={14} />{t('既定に戻す')}</button>
          </span>
          {capturing === shortcut.action && <span className="shortcut-capture" role={captureError ? 'alert' : 'status'}>
            {captureError ?? t('新しいキーを押してください。Escで取りやめます。')}
          </span>}
        </dd>
      </div>)}</dl>
      <SearchQueryHelp headingId="shortcuts-search-help-title" />
      <div className="shortcut-footer">
        <p className="form-hint">{t('入力中のコピーと、画面で選んだ文字のコピーはそのまま使えます。')}</p>
        <button
          type="button"
          className="secondary"
          disabled={allDefault}
          aria-label={t('すべての近道を既定に戻す')}
          onClick={() => { onChange(resetAllKeyboardShortcuts()); setCapturing(null); setCaptureError(null) }}
        ><RotateCcw size={15} />{t('すべて既定に戻す')}</button>
      </div>
    </section>
  </div>
}
