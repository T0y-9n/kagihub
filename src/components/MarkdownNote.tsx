import { useCopied } from './useCopied'
import { Fragment, useMemo, useState, type ReactNode } from 'react'
import { Check, Copy, Square, SquareCheck } from 'lucide-react'
import { openNoteLink } from '../integrations/sitePage'
import { parseMarkdown, type MarkdownBlock, type MarkdownInline, type MarkdownList } from '../features/vault/markdown'
import { t } from '../i18n'
import { copySecret } from '../features/security/clipboardGuard'

const NOTE_FORMAT_KEY = 'key-vault:formatted-notes'

function readFormattedNotes(): boolean {
  if (typeof localStorage === 'undefined') return true
  try { return localStorage.getItem(NOTE_FORMAT_KEY) !== 'off' } catch { return true }
}

function saveFormattedNotes(value: boolean): void {
  if (typeof localStorage === 'undefined') return
  try { localStorage.setItem(NOTE_FORMAT_KEY, value ? 'on' : 'off') } catch { /* Keep the choice for this run. */ }
}

function inlineText(nodes: MarkdownInline[]): string {
  return nodes.map(node => node.type === 'text' || node.type === 'code' ? node.value : inlineText(node.children)).join('')
}

function InlineNodes({ nodes, onOpenError }: { nodes: MarkdownInline[]; onOpenError: () => void }) {
  return nodes.map((node, index) => {
    const key = `${node.type}-${index}`
    if (node.type === 'text') return <Fragment key={key}>{node.value}</Fragment>
    if (node.type === 'code') return <code key={key}>{node.value}</code>
    if (node.type === 'strong') return <strong key={key}><InlineNodes nodes={node.children} onOpenError={onOpenError} /></strong>
    if (node.type === 'emphasis') return <em key={key}><InlineNodes nodes={node.children} onOpenError={onOpenError} /></em>
    const label = inlineText(node.children)
    return <a key={key} href={node.href} title={node.href}
      aria-label={t('{label}（{href}）を開く', { label, href: node.href })}
      onClick={(event) => {
        event.preventDefault()
        void openNoteLink(node.href).catch(onOpenError)
      }}>
      <span><InlineNodes nodes={node.children} onOpenError={onOpenError} /></span>
      <small className="markdown-link-destination">{node.href}</small>
    </a>
  })
}

function ListNode({ node, onOpenError }: { node: MarkdownList; onOpenError: () => void }) {
  // A task mark is shown, not operated: the note is edited in the edit window, so the mark has no
  // tab stop and no handler, and tells assistive technology its state through aria-checked.
  const items = node.items.map((item, index) => <li key={index} className={item.checked === undefined ? undefined : 'markdown-task'}>
    {item.checked !== undefined && <span className="markdown-task-mark" role="checkbox" aria-checked={item.checked}
      aria-readonly="true" aria-label={inlineText(item.children)}>
      {item.checked ? <SquareCheck size={14} aria-hidden="true" /> : <Square size={14} aria-hidden="true" />}
    </span>}
    <InlineNodes nodes={item.children} onOpenError={onOpenError} />
    {item.nested.map((nested, nestedIndex) => <ListNode key={nestedIndex} node={nested} onOpenError={onOpenError} />)}
  </li>)
  return node.ordered ? <ol>{items}</ol> : <ul>{items}</ul>
}

function BlockNode({ node, onOpenError }: { node: MarkdownBlock; onOpenError: () => void }): ReactNode {
  if (node.type === 'list') return <ListNode node={node} onOpenError={onOpenError} />
  if (node.type === 'code-block') return <pre><code>{node.value}</code></pre>
  const children = <InlineNodes nodes={node.children} onOpenError={onOpenError} />
  if (node.type === 'quote') return <blockquote>{children}</blockquote>
  if (node.type === 'paragraph') return <p>{children}</p>
  if (node.level === 1) return <h4>{children}</h4>
  if (node.level === 2) return <h5>{children}</h5>
  return <h6>{children}</h6>
}

export function MarkdownNote({ label, value, copyable = false, onCopied }: { label: string; value: string; copyable?: boolean; onCopied?: () => void }) {
  const [formatted, setFormatted] = useState(readFormattedNotes)
  const [openError, setOpenError] = useState(false)
  const { copied, failed, copy: runCopy } = useCopied()
  const tree = useMemo(() => parseMarkdown(value), [value])
  const changeView = () => {
    const next = !formatted
    setFormatted(next)
    saveFormattedNotes(next)
  }
  const copy = async () => {
    // Notes hold recovery codes and the like, so they leave the clipboard the way a password does.
    if (await runCopy(() => copySecret(value))) onCopied?.()
  }
  const nextView = formatted ? t('書式なし') : t('書式付き')
  return <div className="markdown-note">
    <div className="note-format-actions">
      {copyable && <button type="button" className="text-button" aria-label={t('{label}をコピー', { label })} onClick={() => void copy()}>
        {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}{t('コピー')}</button>}
      {failed && <small className="form-error" role="alert">{t('コピーできませんでした。')}</small>}
      <button type="button" className="text-button" aria-label={t('{label}を{nextView}で見る', { label, nextView })} onClick={changeView}>{t('{nextView}で見る', { nextView })}</button>
    </div>
    {formatted
      ? <div className="markdown-rendered">{tree.map((node, index) => <BlockNode key={index} node={node} onOpenError={() => setOpenError(true)} />)}</div>
      : <p className="description markdown-plain">{value}</p>}
    {openError && <p className="markdown-open-error" role="status">{t('リンクを開けませんでした。')}</p>}
  </div>
}
