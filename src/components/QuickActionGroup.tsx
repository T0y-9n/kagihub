import { ChevronUp } from 'lucide-react'
import {
  Children,
  cloneElement,
  isValidElement,
  useCallback,
  useEffect,
  useRef,
  type ButtonHTMLAttributes,
  type ReactElement,
  type ReactNode,
  type Ref,
} from 'react'

type ActionButton = ReactElement<ButtonHTMLAttributes<HTMLButtonElement>>

export function QuickActionGroup({ id, label, icon, open, onOpenChange, align = 'start', buttonRef, children }: {
  id: string
  label: string
  icon: ReactNode
  open: boolean
  onOpenChange: (open: boolean) => void
  align?: 'start' | 'end'
  buttonRef?: Ref<HTMLButtonElement>
  children: ReactNode
}) {
  const root = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement | null>(null)
  const menu = useRef<HTMLDivElement>(null)
  const menuId = `${id}-menu`

  const setTrigger = useCallback((node: HTMLButtonElement | null) => {
    trigger.current = node
    if (typeof buttonRef === 'function') buttonRef(node)
    else if (buttonRef) buttonRef.current = node
  }, [buttonRef])

  const closeAndReturnFocus = useCallback(() => {
    onOpenChange(false)
    window.setTimeout(() => trigger.current?.focus(), 0)
  }, [onOpenChange])

  useEffect(() => {
    if (!open) return
    menu.current?.querySelector<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')?.focus()
  }, [open])

  useEffect(() => {
    if (!open) return
    const closeFromOutside = (event: PointerEvent) => {
      const target = event.target
      if (!(target instanceof Node) || root.current?.contains(target)) return
      if (target instanceof Element && target.closest('[aria-haspopup="menu"]')) onOpenChange(false)
      else closeAndReturnFocus()
    }
    document.addEventListener('pointerdown', closeFromOutside)
    return () => document.removeEventListener('pointerdown', closeFromOutside)
  }, [closeAndReturnFocus, onOpenChange, open])

  const moveFocus = (event: React.KeyboardEvent<HTMLDivElement>) => {
    const items = [...(menu.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)') ?? [])]
    const current = items.indexOf(document.activeElement as HTMLButtonElement)
    let next: number | undefined
    if (event.key === 'ArrowDown') next = current < 0 ? 0 : (current + 1) % items.length
    else if (event.key === 'ArrowUp') next = current < 0 ? items.length - 1 : (current - 1 + items.length) % items.length
    else if (event.key === 'Home') next = 0
    else if (event.key === 'End') next = items.length - 1
    else if (event.key === 'Escape') {
      event.preventDefault()
      closeAndReturnFocus()
      return
    }
    if (next === undefined || !items[next]) return
    event.preventDefault()
    items[next].focus()
  }

  const actions = Children.toArray(children).filter(isValidElement).map((child) => {
    const action = child as ActionButton
    return cloneElement(action, {
      role: 'menuitem',
      onClick: event => {
        onOpenChange(false)
        action.props.onClick?.(event)
      },
    })
  })

  return <div ref={root} className="quick-action-group">
    <button
      ref={setTrigger}
      type="button"
      className="quick-action-group-trigger"
      aria-haspopup="menu"
      aria-expanded={open}
      aria-controls={menuId}
      onClick={() => onOpenChange(!open)}
    >{icon}{label}<ChevronUp className="quick-action-group-chevron" size={14} aria-hidden="true" /></button>
    {open && <div
      ref={menu}
      id={menuId}
      className={`quick-action-group-menu align-${align}`}
      role="menu"
      aria-label={label}
      onKeyDown={moveFocus}
      onBlur={event => {
        // Tab moved on to something outside: a menu left open behind the focus would cover the screen.
        if (event.relatedTarget instanceof Node && !root.current?.contains(event.relatedTarget)) onOpenChange(false)
      }}
    >{actions}</div>}
  </div>
}
