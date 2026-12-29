import { keysToSelectAtOnce } from './organizeSelection'
import { Bot, Check, Download, FileJson2, ShieldCheck, Upload, X } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { applyChanges, buildOutline, parseProposal, ProposalError, reviewChanges, type ReviewItem } from '../features/vault/organize'
import { t, tKey } from '../i18n/index.ts'

interface Props {
  entries: VaultEntry[]
  space: SpaceKind
  onApply: (entries: VaultEntry[], summary: string) => void
  onClose: () => void
}

const OPERATION_LABELS = { 'set-url': tKey('URLを直す'), 'set-tags': tKey('分類タグ'), move: tKey('移動'), note: tKey('指摘のみ'), 'create-group': tKey('フォルダを作る'), rename: tKey('名前を変える'), 'set-environment': tKey('置き場所'), 'set-description': tKey('覚え書き') } as const

/**
 * Handing an outline to an assistant and taking a proposal back.
 *
 * Two deliberate properties, both visible on this screen: the file that goes out holds titles,
 * URLs and the tree and nothing else, and the file that comes back is a list of suggestions that
 * only change the vault where a person has ticked them.
 */
export function OrganizeDialog({ entries, space, onApply, onClose }: Props) {
  const [items, setItems] = useState<ReviewItem[] | null>(null)
  const [accepted, setAccepted] = useState<ReadonlySet<string>>(new Set())
  const [message, setMessage] = useState('')
  const [failed, setFailed] = useState(false)
  const fileInput = useRef<HTMLInputElement>(null)

  const outline = useMemo(() => buildOutline(entries, space, new Date().toISOString()), [entries, space])
  const applicable = items?.filter((item) => !item.problem && item.change.op !== 'note') ?? []

  const exportOutline = () => {
    const blob = new Blob([JSON.stringify(outline, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `kagihub-outline-${space}-${new Date().toISOString().slice(0, 10)}.json`
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    setFailed(false)
    setMessage(t('{count}件の一覧を書き出しました。IDとパスワードは入っていません。', { count: outline.entries.length }))
  }

  const readProposal = async (file: File) => {
    try {
      const proposal = parseProposal(await file.text())
      if (proposal.space !== space) throw new ProposalError(t('この提案は{value}のものです。金庫を切り替えてください', { value: proposal.space === 'shared' ? t('共有') : t('個人') }))
      const reviewed = reviewChanges(entries, proposal)
      setItems(reviewed)
      // Nothing is ticked to begin with: accepting is the deliberate act, not the default.
      setAccepted(new Set())
      setFailed(false)
      setMessage(t('{count}件の提案を読み込みました。適用するものを選んでください。', { count: reviewed.length }))
    } catch (error) {
      setItems(null)
      setFailed(true)
      setMessage(error instanceof ProposalError ? error.message : t('提案ファイルを読めませんでした'))
    }
  }

  const toggle = (key: string) => {
    const next = new Set(accepted)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    setAccepted(next)
  }

  const apply = () => {
    if (!items) return
    let result: ReturnType<typeof applyChanges>
    try { result = applyChanges(entries, items, accepted, new Date().toISOString()) }
    catch (reason) { setFailed(true); setMessage(reason instanceof ProposalError ? reason.message : t('提案を適用できませんでした')); return }
    if (result.applied === 0) { setFailed(true); setMessage(t('適用するものが選ばれていません')); return }
    onApply(result.entries, t('AIの提案を{applied}件の項目に適用しました', { applied: result.applied }))
  }

  return <div className="modal-backdrop" role="presentation"><section className="modal organize-dialog" role="dialog" aria-modal="true" aria-labelledby="organize-title">
    <div className="modal-header">
      <div><h2 id="organize-title">{t('AIに整理してもらう')}</h2></div>
      <button type="button" className="icon-button" data-escape-closes onClick={onClose} aria-label={t('閉じる')}><X /></button>
    </div>
    <p className="dialog-lead">{t('{value}の一覧を書き出してAIに渡し、返ってきた提案をここで1件ずつ確かめてから適用します。', { value: space === 'shared' ? t('共有') : t('個人') })}</p>
    <div className="backup-boundary"><ShieldCheck /><div><strong>{t('渡すのは項目名・URL・階層だけ')}</strong><span>{t('ID、パスワード、項目の中身は書き出しに含まれません。金庫を開く材料は一切出ません。')}</span></div></div>
    <div className="backup-boundary"><Bot /><div><strong>{t('提案はそのままでは反映されません')}</strong><span>{t('チェックを入れたものだけが金庫に書き込まれます。おかしな提案は外してください。')}</span></div></div>

    <div className="organize-steps">
      <button type="button" className="secondary" onClick={exportOutline}><Download size={17} />{t('一覧を書き出す（{count}件）', { count: outline.entries.length })}</button>
      <button type="button" className="secondary" onClick={() => fileInput.current?.click()}><Upload size={17} />{t('提案を読み込む')}</button>
      <input ref={fileInput} type="file" accept="application/json,.json" hidden onChange={(event) => {
        const file = event.target.files?.[0]
        event.target.value = ''
        if (file) void readProposal(file)
      }} />
    </div>

    {message && <p className={failed ? 'form-error' : 'form-success'} role={failed ? 'alert' : 'status'}>{message}</p>}

    {items && <div className="organize-review">
      <div className="organize-review-head">
        <span>{t('{count}件が適用できます', { count: applicable.length })}{items.length - applicable.length > 0 && t('（{value}件は対象外）', { value: items.length - applicable.length })}</span>
        <button type="button" className="text-button" onClick={() => setAccepted(new Set(keysToSelectAtOnce(items)))}>{t('すべて選ぶ')}</button>
        <button type="button" className="text-button" onClick={() => setAccepted(new Set())}>{t('選択を外す')}</button>
      </div>
      <ul className="organize-list">
        {items.map((item) => <li key={item.key} className={item.problem ? 'is-blocked' : ''}>
          <label>
            <input type="checkbox" checked={accepted.has(item.key)} disabled={Boolean(item.problem) || item.change.op === 'note'} onChange={() => toggle(item.key)} />
            <span className="organize-change">
              <span className="organize-title"><strong>{item.title}</strong><span className="entry-tag">{t(OPERATION_LABELS[item.change.op])}</span></span>
              <span className="organize-diff"><span className="organize-before">{item.before}</span><span aria-hidden="true">→</span><span className="organize-after">{item.after}</span></span>
              <span className="organize-reason">{item.change.reason}</span>
              {item.problem && <span className="organize-problem">{item.problem}</span>}
            </span>
          </label>
        </li>)}
      </ul>
      {applicable.some((item) => item.change.op === 'set-url') && <p className="local-note">{t('URLを替える提案は、パスワードの入力先が変わるため「すべて選ぶ」に入りません。1件ずつ確かめて選んでください。')}</p>}
    </div>}

    <div className="modal-actions">
      <button type="button" className="secondary" onClick={onClose}>{t('閉じる')}</button>
      <button type="button" className="primary" disabled={!items || accepted.size === 0} onClick={apply}><Check size={17} />{t('選んだ{count}件を適用', { count: accepted.size })}</button>
    </div>
    <p className="local-note"><FileJson2 size={15} />{t('書き出しも取り込みも端末内で行われます。サーバーへは送られません。')}</p>
  </section></div>
}
