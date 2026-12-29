import { failureText } from '../i18n/failureText'
import { Copy, ExternalLink, KeyRound, Search, ShieldCheck, UserRound, X } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { isTauri } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { closeQuickAccessWindow, configureAutoTypeShortcut, configureGlobalShortcut, configureSummonShortcut, DESKTOP_AUTO_TYPE_EVENT, isQuickAccessWindowOpen, QUICK_ACCESS_CLOSED_EVENT, QUICK_ACCESS_EVENT, revealUnlockFromQuickAccess, runDesktopAutoType, showQuickAccessWindow } from '../desktop/quickAccess'
import { copySecret } from '../features/security/clipboardGuard'
import { noteActivity, type CopiedField } from '../features/vault/activityLog'
import { DEFAULT_QUICK_ACCESS_SETTINGS, readQuickAccessSettings } from '../features/security/quickAccessSettings'
import { generateTotp, totpConfigFromField } from '../core/totp'
import { filterEntriesBySearch } from '../features/vault/entrySearch'
import { moveQuickAccessSelection } from '../features/vault/quickAccessSelection'
import type { AutoTypeRule } from '../core/types'
import { buildDesktopAutoTypeSteps, clearPendingDesktopAutoTypeTarget, desktopAutoTypeRuleForEntry, findDesktopAutoTypeMatches, readPendingDesktopAutoTypeTarget, rememberDesktopAutoTypeTarget, type DesktopAutoTypeMatch, type DesktopAutoTypeTarget } from '../features/vault/desktopAutoType'
import type { VaultEntry } from '../features/vault/types'
import { resolveUsableEntryReferences, type FieldReferenceOptions } from '../features/vault/fieldReferences'
import { openSitePage } from '../integrations/sitePage'
import { t, tKey } from '../i18n'
import { nativeText } from '../i18n/nativeText'

export type QuickAction = 'username' | 'password' | 'totp' | 'site' | 'desktop-auto-type'

interface DesktopAutoTypeDialogState {
  target: DesktopAutoTypeTarget
  matches: DesktopAutoTypeMatch[]
  onRun?: (entry: VaultEntry, rule?: AutoTypeRule) => Promise<void>
  error?: string
}

function fieldValue(entry: VaultEntry, purposes: readonly string[]): string {
  return entry.fields.find(field => purposes.includes(field.purpose) && field.value)?.value ?? ''
}

function availableActions(entry: VaultEntry): QuickAction[] {
  const actions: QuickAction[] = []
  if (fieldValue(entry, ['username', 'email', 'account-id'])) actions.push('username')
  if (fieldValue(entry, ['password'])) actions.push('password')
  if (fieldValue(entry, ['otp-secret'])) actions.push('totp')
  if (entry.url) actions.push('site')
  return actions
}

async function runAction(entry: VaultEntry, action: QuickAction, isActive: () => boolean): Promise<void> {
  if (action === 'site') { await openSitePage(entry.url); return }
  const noted = (field: CopiedField) => noteActivity({ kind: 'copy', space: entry.space, entryId: entry.id, entryTitle: entry.title, field })
  if (action === 'username') {
    await copySecret(fieldValue(entry, ['username', 'email', 'account-id']))
    noted('username')
    return
  }
  if (action === 'password') { await copySecret(fieldValue(entry, ['password'])); noted('password'); return }
  const config = totpConfigFromField(fieldValue(entry, ['otp-secret']))
  if (!config) throw new Error('TOTP_SETTING_INVALID')
  const code = (await generateTotp(config)).code
  if (isActive()) { await copySecret(code); noted('totp') }
}

/** Shown when a re-prompt item has not been confirmed in the main window in the last five minutes. */
export const QUICK_ACCESS_REPROMPT_MESSAGE = tKey('この項目は見る前に確かめる印が付いています。鍵ハブ本体で項目を開き、確かめてから使ってください（5 分間有効）。')

/** The window shows this many; the rest is announced as a count so a missing item is not taken for a missing record. */
const SHOWN_RESULTS = 10

export function QuickAccessDialog({ locked, entries, canUseReference, onDismiss, desktopAutoType, needsReprompt, onUsed }: {
  locked: boolean
  entries: readonly VaultEntry[]
  canUseReference?: FieldReferenceOptions['canUse']
  onDismiss?: () => void
  /** Called after a value of the item was copied; the app records the use. */
  onUsed?: (entry: VaultEntry) => void
  desktopAutoType?: DesktopAutoTypeDialogState
  /** True when the action reveals, copies or types a secret of a re-prompt item not yet confirmed. */
  needsReprompt?: (entry: VaultEntry, action: QuickAction) => boolean
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const search = useRef<HTMLInputElement>(null)
  const rowElements = useRef<(HTMLLIElement | null)[]>([])
  const operationRevision = useRef(0)
  const lockedRef = useRef(locked)
  lockedRef.current = locked
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState(0)
  const [error, setError] = useState('')
  const [running, setRunning] = useState(false)
  const resolvedEntries = useMemo(() => resolveUsableEntryReferences(entries, { canUse: canUseReference }), [canUseReference, entries])
  // Desktop Auto-Type types the resolved values too; a match whose reference cannot be resolved is left out.
  const desktopEntries = useMemo(() => {
    if (!desktopAutoType?.matches.length) return resolvedEntries
    const byId = new Map(resolvedEntries.map(entry => [entry.id, entry]))
    return desktopAutoType.matches.map(match => byId.get(match.entry.id)).filter((entry): entry is VaultEntry => Boolean(entry))
  }, [desktopAutoType, resolvedEntries])
  const found = useMemo(() => filterEntriesBySearch(desktopEntries.filter(entry => entry.kind !== 'group'), query, resolvedEntries, 'quick'), [desktopEntries, query, resolvedEntries])
  const rows = useMemo(() => found.slice(0, SHOWN_RESULTS), [found])

  useEffect(() => {
    if (dialog.current && !dialog.current.open) dialog.current.showModal()
    search.current?.focus()
  }, [])
  useEffect(() => { setSelected(current => Math.min(current, Math.max(0, rows.length - 1))) }, [rows.length])
  useEffect(() => { rowElements.current[selected]?.scrollIntoView({ block: 'nearest' }) }, [rows.length, selected])
  useEffect(() => {
    if (locked) operationRevision.current += 1
    return () => { operationRevision.current += 1 }
  }, [locked])

  const dismiss = () => {
    void closeQuickAccessWindow().finally(() => onDismiss?.())
  }
  const openUnlock = () => {
    void revealUnlockFromQuickAccess(Boolean(desktopAutoType), onDismiss)
  }
  const execute = async (entry: VaultEntry, action: QuickAction) => {
    if (running) return
    // The small window never asks for the passphrase itself: it sits in the top layer above any other dialog.
    if (needsReprompt?.(entry, action)) { setError(t(QUICK_ACCESS_REPROMPT_MESSAGE)); return }
    const revision = ++operationRevision.current
    setRunning(true); setError('')
    try {
      if (action === 'desktop-auto-type') {
        const rule = desktopAutoTypeRuleForEntry(desktopAutoType?.matches ?? [], entry)
        await desktopAutoType?.onRun?.(entry, rule)
      } else {
        await runAction(entry, action, () => revision === operationRevision.current && !lockedRef.current)
        if (action !== 'site') onUsed?.(entry)
        dismiss()
      }
    } catch (caught) {
      setError(action === 'desktop-auto-type' ? failureText(caught, t('Auto-Type を実行できませんでした。')) :
        action === 'site' ? t('サイトを開けませんでした。https のページを確認してください。') : t('コピーできませんでした。もう一度試してください。'))
    }
    finally { setRunning(false) }
  }
  const defaultAction = (entry: VaultEntry): QuickAction | null => {
    if (desktopAutoType) return 'desktop-auto-type'
    const actions = availableActions(entry)
    return actions.includes('password') ? 'password' : actions.includes('site') ? 'site' : actions[0] ?? null
  }

  return <dialog ref={dialog} className="modal quick-access-dialog" role="dialog" aria-label={t('すぐ呼べる検索')}
    onCancel={event => { event.preventDefault(); dismiss() }} onClick={event => { if (event.target === event.currentTarget) dismiss() }}>
    <div className="modal-header"><div><span className="eyebrow"><ShieldCheck size={15} />{desktopAutoType ? 'Auto-Type' : t('すぐ呼べる検索')}</span><h2>{desktopAutoType ? t('打ち込む先: {value}', { value: desktopAutoType.target.title || desktopAutoType.target.executableName }) : t('鍵ハブ')}</h2></div>
      <button type="button" role="button" className="icon-button" onClick={dismiss} aria-label={t('すぐ呼べる検索を閉じる')}><X /></button></div>
    {locked ? <div className="quick-access-locked" role="status">
      <KeyRound size={24} aria-hidden="true" /><strong>{t('鍵ハブを開いて解錠してください')}</strong><small>{t('この窓には項目名や値を出していません。本体の解錠画面から続けてください。')}</small>
      <button type="button" role="button" className="primary" aria-label={t('鍵ハブの解錠画面を開く')} onClick={openUnlock}>{t('解錠画面へ')}</button>
    </div> : <>
      <label className="quick-access-search"><Search size={18} aria-hidden="true" /><input ref={search} role="combobox" aria-haspopup="grid" aria-autocomplete="list" aria-expanded={rows.length > 0} aria-label={desktopAutoType ? t('項目名で検索') : t('項目名またはURLで検索')}
        aria-controls="quick-access-results" aria-activedescendant={rows.length ? `quick-access-result-${selected}` : undefined}
        value={query} onChange={event => { setQuery(event.target.value); setSelected(0) }} placeholder={desktopAutoType ? t('項目名') : t('項目名または URL')}
        onKeyDown={event => {
          if (event.key === 'ArrowDown') { event.preventDefault(); setSelected(current => moveQuickAccessSelection(current, 1, rows.length)) }
          else if (event.key === 'ArrowUp') { event.preventDefault(); setSelected(current => moveQuickAccessSelection(current, -1, rows.length)) }
          else if (event.key === 'Enter') { const row = rows[selected]; const action = row ? defaultAction(row) : null; if (row && action) { event.preventDefault(); void execute(row, action) } }
        }} /></label>
      <p className="quick-access-help">{desktopAutoType ? t('{executableName}へ打ち込む項目を選びます。上下で選び、Enter で実行します。', { executableName: desktopAutoType.target.executableName }) : t('上下で選び、Enter で既定の操作。Esc で元の画面へ戻ります。')}</p>
      <ul id="quick-access-results" className="quick-access-results" role="grid" aria-label={t('検索結果')}>
        {rows.map((entry, index) => {
          const actions = availableActions(entry)
          const primary = defaultAction(entry)
          const publicName = t('{title} {value} {value2}件目', { title: entry.title, value: entry.url || t('URL なし'), value2: index + 1 })
          return <li key={`${entry.space}/${entry.id}`} id={`quick-access-result-${index}`} ref={element => { rowElements.current[index] = element }}
            role="row" aria-label={publicName} aria-selected={index === selected} className={index === selected ? 'is-selected' : ''}>
            <div role="gridcell" className="quick-access-cell"><button type="button" role="button" className="quick-access-primary" aria-label={t('{publicName}の既定の操作', { publicName })} disabled={!primary || running}
              onMouseEnter={() => setSelected(index)} onClick={() => { if (primary) void execute(entry, primary) }}>
              <strong>{entry.title}</strong><small>{entry.url || t('URL なし')}</small>
            </button></div>
            <div role="gridcell" className="quick-access-row-actions" aria-label={t('{publicName}の操作', { publicName })}>
              {desktopAutoType && <button type="button" role="button" aria-label={t('{publicName}へAuto-Type', { publicName })} disabled={running} onClick={() => void execute(entry, 'desktop-auto-type')}><KeyRound aria-hidden="true" /><span>Auto-Type</span></button>}
              {!desktopAutoType && actions.includes('username') && <button type="button" role="button" aria-label={t('{publicName}のIDをコピー', { publicName })} disabled={running} onClick={() => void execute(entry, 'username')}><UserRound aria-hidden="true" /><span>ID</span></button>}
              {!desktopAutoType && actions.includes('password') && <button type="button" role="button" aria-label={t('{publicName}のパスワードをコピー', { publicName })} disabled={running} onClick={() => void execute(entry, 'password')}><Copy aria-hidden="true" /><span>{t('パスワード')}</span></button>}
              {!desktopAutoType && actions.includes('totp') && <button type="button" role="button" aria-label={t('{publicName}のワンタイムコードをコピー', { publicName })} disabled={running} onClick={() => void execute(entry, 'totp')}><ShieldCheck aria-hidden="true" /><span>{t('ワンタイム')}</span></button>}
              {!desktopAutoType && actions.includes('site') && <button type="button" role="button" aria-label={t('{publicName}のサイトを開く', { publicName })} disabled={running} onClick={() => void execute(entry, 'site')}><ExternalLink aria-hidden="true" /><span>{t('サイト')}</span></button>}
            </div>
          </li>
        })}
      </ul>
      {found.length > rows.length && <p className="quick-access-help" role="status">{t('ほかに{count}件あります。言葉を足して絞り込んでください。', { count: found.length - rows.length })}</p>}
      {!rows.length && <p className="empty-state" role="status">{desktopAutoType ? t('項目名に合う項目はありません。') : t('項目名または URL に合う項目はありません。小窓では項目名と URL だけを検索します。指定は title: と url: が使えます。')}</p>}
      {error && <p className="breach-error" role="alert">{error}</p>}
      {desktopAutoType?.error && <p className="breach-error" role="alert">{desktopAutoType.error}</p>}
    </>}
  </dialog>
}

export function QuickAccessHost({ locked, entries, autoTypeEntries = entries, canUseReference, needsReprompt, onUsed }: {
  locked: boolean
  entries: readonly VaultEntry[]
  /** Items desktop Auto-Type may type into another window; fill-only items of a member who cannot write are left out. */
  autoTypeEntries?: readonly VaultEntry[]
  canUseReference?: FieldReferenceOptions['canUse']
  needsReprompt?: (entry: VaultEntry, action: QuickAction) => boolean
  /** Called after an item was copied or typed by desktop Auto-Type; the app records the use. */
  onUsed?: (entry: VaultEntry) => void
}) {
  const [open, setOpen] = useState(false)
  const [desktopAutoType, setDesktopAutoType] = useState<DesktopAutoTypeDialogState | undefined>()
  const [targetNotice, setTargetNotice] = useState('')
  const lockedRef = useRef(locked)
  const entriesRef = useRef(autoTypeEntries)
  const executeDesktopRef = useRef<(entry: VaultEntry, rule?: AutoTypeRule) => Promise<void>>(async () => undefined)
  const onUsedRef = useRef(onUsed)
  const needsRepromptRef = useRef(needsReprompt)
  lockedRef.current = locked
  entriesRef.current = autoTypeEntries
  needsRepromptRef.current = needsReprompt
  onUsedRef.current = onUsed

  const errorMessage = (caught: unknown): string => {
    const message = caught instanceof Error ? caught.message : String(caught)
    if (message.includes('AUTO_TYPE_FIELD_NOT_FOUND')) return t('この項目には、手順で使う入力値が揃っていません。')
    if (message.includes('TOTP_SETTING_INVALID')) return t('この項目のワンタイムコード設定を読めません。')
    return message ? nativeText(message) : t('Auto-Type を実行できませんでした。')
  }

  executeDesktopRef.current = async (entry, rule) => {
    const target = readPendingDesktopAutoTypeTarget()
    if (!target) {
      setDesktopAutoType(current => current ? { ...current, error: t('打ち込む先を覚えてから2分を過ぎました。もう一度近道キーを押してください。') } : current)
      return
    }
    try {
      // The one-match shortcut types without showing the list; a re-prompt item still waits for its check.
      if (needsRepromptRef.current?.(entry, 'desktop-auto-type')) throw new Error(t(QUICK_ACCESS_REPROMPT_MESSAGE))
      const steps = await buildDesktopAutoTypeSteps(entry, rule)
      await closeQuickAccessWindow()
      const result = await runDesktopAutoType(target, steps)
      if (result.status === 'targetChanged') throw new Error(t('入力先の窓が変わったため、Auto-Type を止めました。'))
      clearPendingDesktopAutoTypeTarget()
      onUsedRef.current?.(entry)
      setDesktopAutoType(undefined)
      setOpen(false)
    } catch (caught) {
      const matches = findDesktopAutoTypeMatches(entriesRef.current, target.title)
      setDesktopAutoType({ target, matches, onRun: executeDesktopRef.current, error: errorMessage(caught) })
      await showQuickAccessWindow()
      setOpen(true)
    }
  }

  useEffect(() => {
    if (!isTauri()) return
    let active = true
    const stops: (() => void)[] = []
    void (async () => {
      const handleDesktopTarget = async (target: DesktopAutoTypeTarget, remember: boolean) => {
        if (remember) rememberDesktopAutoTypeTarget(target)
        setTargetNotice(t('Auto-Type の打ち込み先: {value}', { value: target.title || target.executableName }))
        window.setTimeout(() => setTargetNotice(''), 4_000)
        try {
          if ('Notification' in window && Notification.permission === 'granted') {
            new Notification(t('鍵ハブ Auto-Type'), { body: t('打ち込む先: {value}', { value: target.title || target.executableName }) })
          }
        } catch { /* The in-page status remains when Windows notifications are unavailable. */ }
        if (lockedRef.current) {
          setDesktopAutoType({ target, matches: [] })
          await showQuickAccessWindow()
          setOpen(true)
          return
        }
        const matches = findDesktopAutoTypeMatches(entriesRef.current, target.title)
        if (matches.length === 1) {
          await executeDesktopRef.current(matches[0]!.entry, matches[0]!.rule)
          return
        }
        setDesktopAutoType({ target, matches, onRun: executeDesktopRef.current })
        await showQuickAccessWindow()
        setOpen(true)
      }
      const openStop = await listen(QUICK_ACCESS_EVENT, () => { if (active) setOpen(true) })
      if (!active) { openStop(); return }
      stops.push(openStop)
      const closedStop = await listen(QUICK_ACCESS_CLOSED_EVENT, () => { if (active) setOpen(false) })
      if (!active) { closedStop(); return }
      stops.push(closedStop)
      const desktopStop = await listen<DesktopAutoTypeTarget>(DESKTOP_AUTO_TYPE_EVENT, event => {
        if (active) void handleDesktopTarget({ ...event.payload, executableName: nativeText(event.payload.executableName) }, true)
      })
      if (!active) { desktopStop(); return }
      stops.push(desktopStop)
      const nativeOpen = await isQuickAccessWindowOpen()
      if (!active) return
      setOpen(nativeOpen)
      let settings
      try { settings = readQuickAccessSettings() } catch { settings = DEFAULT_QUICK_ACCESS_SETTINGS }
      if (active) {
        const taken: string[] = []
        for (const [enabled, shortcut, configure] of [
          [settings.enabled, settings.shortcut, configureGlobalShortcut],
          [settings.autoTypeEnabled, settings.autoTypeShortcut, configureAutoTypeShortcut],
          [settings.summonEnabled, settings.summonShortcut, configureSummonShortcut],
        ] as const) {
          const status = await configure(enabled, shortcut).catch(() => null)
          if (enabled && !status?.registered) taken.push(shortcut)
        }
        if (active && taken.length > 0) {
          setTargetNotice(t('近道キー {value} を使えません。ほかのアプリが使っていないか確かめ、設定で別のキーに替えてください。', { value: taken.join(t('、')) }))
          window.setTimeout(() => setTargetNotice(''), 12_000)
        }
        const pending = readPendingDesktopAutoTypeTarget()
        if (pending) await handleDesktopTarget(pending, false)
      }
    })().catch(() => undefined)
    return () => { active = false; stops.forEach(stop => stop()) }
  }, [])
  return <>
    {targetNotice && <div className="notice-toast" role="status">{targetNotice}</div>}
    {open && <QuickAccessDialog locked={locked} entries={locked ? [] : entries} canUseReference={canUseReference} desktopAutoType={desktopAutoType} needsReprompt={needsReprompt} onUsed={onUsed} onDismiss={() => {
      if (desktopAutoType) clearPendingDesktopAutoTypeTarget()
      setOpen(false)
      setDesktopAutoType(undefined)
    }} />}
  </>
}
