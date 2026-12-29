import { useEffect, useRef } from 'react'
import { t } from '../i18n'
import { PasswordGenerator, type PasswordGeneratorHistoryHandlers } from './PasswordGenerator'

export function StandalonePasswordGeneratorDialog({ history, onClose }: {
  history: PasswordGeneratorHistoryHandlers
  onClose: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const element = dialog.current
    if (element && !element.open) element.showModal()
  }, [])

  return <dialog
    ref={dialog}
    className="modal standalone-password-generator"
    aria-label={t('パスワードを作る')}
    onCancel={event => { event.preventDefault(); onClose() }}
    onKeyDown={event => {
      if (event.key === 'Escape' && event.target instanceof Element && event.target.closest('[role="dialog"]')) {
        event.preventDefault()
      }
    }}
  >
    <PasswordGenerator currentPassword="" history={history} onClose={onClose} standalone />
  </dialog>
}
