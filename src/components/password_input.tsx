import { Eye, EyeOff } from 'lucide-react'
import { useState, type ComponentProps, type ReactNode } from 'react'
import { t } from '../i18n'

type Props = Omit<ComponentProps<'input'>, 'type' | 'children'> & {
  label: string
  children?: ReactNode
}

export function PasswordInput({ label, children, ...input }: Props) {
  const [visible, setVisible] = useState(false)
  const action = visible ? t('{label}を隠す', { label }) : t('{label}を表示', { label })
  return <div className="password-input-row">
    <input type={visible ? 'text' : 'password'} aria-label={label} {...input}
      spellCheck={false} autoCorrect="off" autoCapitalize="off" />
    <button type="button" className="generator-open" aria-label={action} title={action} onClick={() => setVisible(!visible)}>
      {visible ? <EyeOff size={17} aria-hidden="true" /> : <Eye size={17} aria-hidden="true" />}
    </button>
    {children}
  </div>
}

/** A concealed multiline secret with its own show button. The value still cannot be copied, cut or dragged out of it. */
export function SecretTextarea({ label, ...textarea }: Omit<ComponentProps<'textarea'>, 'children' | 'className'> & { label: string }) {
  const [visible, setVisible] = useState(false)
  const action = visible ? t('{label}を隠す', { label }) : t('{label}を表示', { label })
  return <div className="password-input-row">
    <textarea className={visible ? 'secret-multiline is-shown' : 'secret-multiline'} aria-label={label} {...textarea}
      autoComplete="off" spellCheck={false} autoCapitalize="none" autoCorrect="off"
      onCopy={(event) => event.preventDefault()} onCut={(event) => event.preventDefault()} onDragStart={(event) => event.preventDefault()} />
    <button type="button" className="generator-open" aria-label={action} title={action} onClick={() => setVisible(!visible)}>
      {visible ? <EyeOff size={17} aria-hidden="true" /> : <Eye size={17} aria-hidden="true" />}
    </button>
  </div>
}
