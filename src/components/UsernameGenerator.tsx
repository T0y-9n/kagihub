import { Check, RefreshCw, UserRound, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import {
  generateEmailAlias,
  generateWordUsername,
  isEmailAliasBase,
  USERNAME_SEPARATORS,
  type UsernameDigits,
  type UsernameSeparator,
  type WordUsernameOptions,
} from '../features/security/usernameGenerator'
import { t, tKey } from '../i18n/index.ts'

type UsernameMode = 'words' | 'email'

/** Reads and keeps the last base address in the encrypted personal space (absent: nothing is remembered). */
export interface EmailAliasBaseHandlers {
  read: () => Promise<string>
  remember: (base: string) => Promise<void>
}

const DIGIT_CHOICES: readonly { value: UsernameDigits; label: string }[] = [
  { value: 0, label: tKey('無し') }, { value: 2, label: tKey('2桁') }, { value: 3, label: tKey('3桁') }, { value: 4, label: tKey('4桁') },
]

function candidateFor(mode: UsernameMode, words: WordUsernameOptions, base: string, aliasLength: number): string {
  if (mode === 'words') return generateWordUsername(words)
  return isEmailAliasBase(base) ? generateEmailAlias(base, aliasLength) : ''
}

export function UsernameGenerator({ currentUsername, emailBase, onUse, onClose }: {
  currentUsername: string
  emailBase?: EmailAliasBaseHandlers
  onUse: (value: string) => void
  onClose: () => void
}) {
  const [mode, setMode] = useState<UsernameMode>('words')
  const [words, setWords] = useState<WordUsernameOptions>({ separator: '_', digits: 0 })
  const [base, setBase] = useState('')
  const [rememberedBase, setRememberedBase] = useState('')
  const [aliasLength, setAliasLength] = useState(8)
  const [candidate, setCandidate] = useState(() => candidateFor('words', { separator: '_', digits: 0 }, '', 8))
  const [busy, setBusy] = useState(false)
  // Read the remembered address once when the panel opens; the parent passes a fresh handler object on every render.
  const emailBaseOnOpen = useRef(emailBase)

  const regenerate = (nextMode = mode, nextWords = words, nextBase = base, nextLength = aliasLength) =>
    setCandidate(candidateFor(nextMode, nextWords, nextBase, nextLength))

  useEffect(() => {
    const handlers = emailBaseOnOpen.current
    if (!handlers) return
    let alive = true
    handlers.read().then((stored) => {
      if (!alive || !stored) return
      setRememberedBase(stored)
      setBase(previous => previous || stored)
    }).catch(() => { /* Nothing remembered can be read (vault busy or locked): the person types the address. */ })
    return () => { alive = false }
  }, [])

  const switchMode = (next: UsernameMode) => { setMode(next); regenerate(next) }
  const changeWords = (next: WordUsernameOptions) => { setWords(next); regenerate(mode, next) }
  const changeBase = (next: string) => { setBase(next); regenerate(mode, words, next) }
  const changeLength = (next: number) => { setAliasLength(next); regenerate(mode, words, base, next) }

  const use = async () => {
    if (busy || !candidate) return
    setBusy(true)
    const trimmed = base.trim()
    if (mode === 'email' && emailBase && trimmed !== rememberedBase) {
      try { await emailBase.remember(trimmed); setRememberedBase(trimmed) }
      catch { /* The alias is still usable; only the base address could not be kept for next time. */ }
    }
    onUse(candidate)
  }

  const baseInvalid = mode === 'email' && base.trim() !== '' && !isEmailAliasBase(base)
  return <section className="password-generator username-generator" aria-label={t('ユーザー名を作る')}>
    <div className="generator-heading"><div><UserRound size={17} /><strong>{t('ユーザー名を作る')}</strong></div><button type="button" className="icon-button" onClick={onClose} aria-label={t('ユーザー名の生成を閉じる')}><X size={16} /></button></div>
    <div className="generator-mode" role="group" aria-label={t('ユーザー名の作り方')}>
      <button type="button" aria-pressed={mode === 'words'} onClick={() => switchMode('words')}>{t('単語のつなぎ')}</button>
      <button type="button" aria-pressed={mode === 'email'} onClick={() => switchMode('email')}>{t('メールの別名')}</button>
    </div>
    <div className="generated-value wrap"><code>{candidate}</code></div>
    {mode === 'words' ? <fieldset className="character-options"><legend>{t('区切りと数字')}</legend>
      <label className="separator-choice">{t('区切り')}<select value={words.separator} onChange={(event) => changeWords({ ...words, separator: event.target.value as UsernameSeparator })}>{USERNAME_SEPARATORS.map(item => <option key={item.label} value={item.value}>{t(item.label)}</option>)}</select></label>
      <label className="separator-choice">{t('数字')}<select value={words.digits} onChange={(event) => changeWords({ ...words, digits: Number(event.target.value) as UsernameDigits })}>{DIGIT_CHOICES.map(item => <option key={item.value} value={item.value}>{t(item.label)}</option>)}</select></label>
      <span className="passphrase-note">{t('EFF の英単語の一覧（CC BY 3.0）から 2 語を、端末の中でランダムに選びます。')}</span>
    </fieldset> : <fieldset className="character-options"><legend>{t('基のメールアドレス')}</legend>
      <label className="generator-text-option">{t('基のアドレス')}<input type="email" value={base} placeholder="name@example.com" autoComplete="off"
        onChange={(event) => changeBase(event.target.value)}
        onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); event.stopPropagation() } }} /></label>
      <label className="separator-choice">{t('足す字数')}<select value={aliasLength} onChange={(event) => changeLength(Number(event.target.value))}>{[6, 7, 8].map(length => <option key={length} value={length}>{t('{length}字', { length })}</option>)}</select></label>
      <span className="passphrase-note">{t('「+」の後ろに英小文字と数字を足した別名を作ります（Gmail・Outlook・iCloud など「+」付きの宛先を受け取れるメールで使えます）。外の別名サービスには送りません。基のアドレスは、使ったときに個人の金庫へ暗号化して覚えます。')}</span>
    </fieldset>}
    {baseInvalid && <p className="form-error">{t('基のメールアドレスを name@example.com の形で入れてください。')}</p>}
    {currentUsername && <p className="replace-note">{t('現在のログインIDは、下のボタンを押すまで変更されません。')}</p>}
    <div className="generator-tools" role="group" aria-label={t('候補の操作')}><button type="button" className="secondary regenerate-password" disabled={!candidate} onClick={() => regenerate()}><RefreshCw size={16} />{t('もう一度作る')}</button></div>
    <button type="button" className="primary wide" disabled={busy || !candidate} onClick={() => void use()}><Check size={16} />{t('この候補を使用')}</button>
  </section>
}
