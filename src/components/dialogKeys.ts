import { dialogFocusLoopTarget } from './dialogFocus'

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])'

/** Dialogs drawn over the app, in document order. A native `<dialog>` keeps focus and Escape to itself. */
export function openModalDialogs(root: ParentNode): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>('[role="dialog"][aria-modal="true"], [role="alertdialog"][aria-modal="true"]')]
    .filter((dialog) => !dialog.closest('dialog'))
}

/**
 * One place for the keys every dialog needs: Tab stays inside the one on top, and Escape presses its
 * `data-escape-closes` button. Dialogs that hold typed or one-time content leave that mark out on purpose.
 */
export function installDialogKeys(target: Window): () => void {
  const onKey = (event: KeyboardEvent) => {
    // While an IME is composing, Escape and Tab belong to it.
    if (event.defaultPrevented || event.isComposing || (event.key !== 'Tab' && event.key !== 'Escape')) return
    const { document } = target
    if (document.querySelector('dialog[open]')) return
    const top = openModalDialogs(document).at(-1)
    if (!top) return
    if (event.key === 'Escape') {
      const close = top.querySelector<HTMLButtonElement>('button[data-escape-closes]:not([disabled])')
      if (!close) return
      event.preventDefault()
      close.click()
      return
    }
    const focusable = [...top.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((element) => element.getClientRects().length > 0)
    const next = dialogFocusLoopTarget(focusable.indexOf(document.activeElement as HTMLElement), focusable.length, event.shiftKey)
    if (next === null || (top.contains(document.activeElement) && !focusable.includes(document.activeElement as HTMLElement))) return
    event.preventDefault()
    focusable[next]?.focus()
  }
  target.addEventListener('keydown', onKey)
  return () => target.removeEventListener('keydown', onKey)
}
