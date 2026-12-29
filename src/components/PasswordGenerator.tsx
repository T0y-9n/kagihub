import { failureText } from '../i18n/failureText'
import { Check, ClipboardCopy, Eye, EyeOff, History, RefreshCw, WandSparkles, X } from 'lucide-react'
import { useCallback, useRef, useState } from 'react'
import type { GeneratedPasswordHistoryItem } from '../core'
import { copySecret, currentClipboardClearSeconds } from '../features/security/clipboardGuard'
import { clipboardClearPhrase } from '../features/security/clipboardClearDelay'
import { assessPassword, passwordBits, pinBits, type PasswordGeneratorOptions, type PasswordStrength } from '../features/security/passwordSecurity'
import { passphraseBits, PASSPHRASE_SEPARATORS, type PassphraseOptions, type PassphraseSeparator } from '../features/security/passphrase'
import { GeneratedPasswordHistoryDialog } from './GeneratedPasswordHistoryDialog'
import {
  addPasswordGeneratorProfile,
  deletePasswordGeneratorProfile,
  generateFromSettings,
  generateForSitePasswordRule,
  generatePasswordList,
  generatorSettingsForProfile,
  PASSWORD_LIST_MAX,
  PASSWORD_LIST_MIN,
  readPasswordGeneratorProfileState,
  passwordRuleForUrl,
  renamePasswordGeneratorProfile,
  savePasswordGeneratorProfileState,
  setDefaultPasswordGeneratorProfile,
  type PasswordGeneratorMode,
  type PasswordGeneratorProfileState,
  type PasswordGeneratorSettings,
  STANDARD_GENERATOR_PROFILE_ID,
} from '../features/security/passwordGeneratorProfiles'
import { PasswordGeneratorProfileDialog, PasswordGeneratorProfileSaveDialog } from './PasswordGeneratorProfileDialog'
import { t } from '../i18n/index.ts'

/** Words are judged by their bits, as the character rules would call "cable-orbit-mango" weak for having one case. */
function passphraseStrength(bits: number): { strength: PasswordStrength; label: string } {
  if (bits >= 70) return { strength: 'strong', label: t('強い') }
  if (bits >= 50) return { strength: 'fair', label: t('改善できます') }
  return { strength: 'weak', label: t('弱い') }
}

/** "About N bits" for settings the generator accepts; nothing while they are invalid (the error line says
 *  why). */
function characterBitsLabel(options: PasswordGeneratorOptions): string {
  try { return t('約{value}ビット・', { value: Math.floor(passwordBits(options)) }) }
  catch { return '' }
}

export interface PasswordGeneratorHistoryHandlers {
  remember: (value: string) => Promise<void>
  read: () => Promise<GeneratedPasswordHistoryItem[]>
  remove: (id: string) => Promise<GeneratedPasswordHistoryItem[]>
  clear: () => Promise<void>
}

export function PasswordGenerator({ currentPassword, url = '', history, onUse, onClose, standalone = false }: {
  currentPassword: string
  standalone?: boolean
  url?: string
  history?: PasswordGeneratorHistoryHandlers
  onUse?: (value: string) => void
  onClose: () => void
}) {
  const [{ profiles: initialProfiles, settings: initialSettings }] = useState(() => {
    const profiles = readPasswordGeneratorProfileState()
    return { profiles, settings: generatorSettingsForProfile(profiles, profiles.defaultProfileId) }
  })
  const [profileState, setProfileState] = useState<PasswordGeneratorProfileState>(initialProfiles)
  const [selectedProfileId, setSelectedProfileId] = useState(initialProfiles.defaultProfileId)
  const [mode, setMode] = useState<PasswordGeneratorMode>(initialSettings.mode)
  const [options, setOptions] = useState<PasswordGeneratorOptions>(initialSettings.characters)
  const [words, setWords] = useState<PassphraseOptions>(initialSettings.words)
  const [pinLength, setPinLength] = useState(initialSettings.pinLength)
  const [candidate, setCandidate] = useState(() => generateFromSettings(initialSettings))
  const [visible, setVisible] = useState(false)
  const [error, setError] = useState('')
  const [saveOpen, setSaveOpen] = useState(false)
  const [manageOpen, setManageOpen] = useState(false)
  const saveButton = useRef<HTMLButtonElement>(null)
  const manageButton = useRef<HTMLButtonElement>(null)
  const settings = (nextMode = mode, nextOptions = options, nextWords = words, nextPinLength = pinLength): PasswordGeneratorSettings =>
    ({ mode: nextMode, characters: nextOptions, words: nextWords, pinLength: nextPinLength })
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [historyItems, setHistoryItems] = useState<GeneratedPasswordHistoryItem[] | null>(null)
  const historyButton = useRef<HTMLButtonElement>(null)
  // The list lives only in this component's state: it is gone when the section is folded or the generator
  // closes, and none of it enters the generated-password history (which value gets used is unknown).
  const [listCount, setListCount] = useState(10)
  const [list, setList] = useState<string[]>([])
  const [listError, setListError] = useState('')
  const siteRule = passwordRuleForUrl(url)
  const generateForSite = () => {
    if (!siteRule) return
    try { setCandidate(generateForSitePasswordRule(siteRule)); setMode('characters'); setError(''); setSelectedProfileId('') }
    catch (reason) { setError(failureText(reason, t('サイトの規則では生成できませんでした。'))) }
  }
  const regenerate = (nextMode = mode, nextOptions = options, nextWords = words, nextPinLength = pinLength) => {
    try { setCandidate(generateFromSettings(settings(nextMode, nextOptions, nextWords, nextPinLength))); setError('') }
    catch (reason) { setError(failureText(reason, t('生成できませんでした。'))) }
  }
  const changed = () => setSelectedProfileId('')
  const change = (next: PasswordGeneratorOptions) => { changed(); setOptions(next); regenerate(mode, next) }
  const changeWords = (next: PassphraseOptions) => { changed(); setWords(next); regenerate(mode, options, next) }
  const changePinLength = (next: number) => { changed(); setPinLength(next); regenerate(mode, options, words, next) }
  const switchMode = (next: PasswordGeneratorMode) => { changed(); setMode(next); regenerate(next) }
  const applyProfileState = (state: PasswordGeneratorProfileState, id: string) => {
    const next = generatorSettingsForProfile(state, id)
    setSelectedProfileId(id)
    setMode(next.mode)
    setOptions(next.characters)
    setWords(next.words)
    setPinLength(next.pinLength)
    regenerate(next.mode, next.characters, next.words, next.pinLength)
  }
  const applyProfile = (id: string) => applyProfileState(profileState, id)
  const store = (next: PasswordGeneratorProfileState) => { savePasswordGeneratorProfileState(next); setProfileState(next) }
  const closeSave = () => { setSaveOpen(false); saveButton.current?.focus() }
  const closeManage = () => { setManageOpen(false); manageButton.current?.focus() }
  const saveProfile = (name: string) => {
    const id = crypto.randomUUID()
    const next = addPasswordGeneratorProfile(profileState, name, settings(), id)
    store(next)
    setSelectedProfileId(id)
    closeSave()
  }
  const renameProfile = (id: string, name: string) => store(renamePasswordGeneratorProfile(profileState, id, name))
  const deleteProfile = (id: string) => {
    const next = deletePasswordGeneratorProfile(profileState, id)
    store(next)
    if (selectedProfileId === id) applyProfileState(next, next.defaultProfileId)
  }
  const defaultProfile = (id: string) => store(setDefaultPasswordGeneratorProfile(profileState, id))
  const characterAssessment = mode === 'characters' ? assessPassword(candidate) : undefined
  const strength = mode === 'words' ? passphraseStrength(passphraseBits(words)) : mode === 'pin' ? { strength: 'weak' as const, label: t('暗証番号用') } : characterAssessment!
  const strengthReason = characterAssessment?.reason
  const summary = mode === 'words' ? t('約{value}ビット・{words}語', { value: Math.floor(passphraseBits(words)), words: words.words })
    : mode === 'pin' ? t('約{value}ビット・{pinLength}桁', { value: Math.floor(pinBits(pinLength)), pinLength }) : t('{value}{count}文字', { value: characterBitsLabel(options), count: options.length })
  const remember = async () => {
    if (!history) return true
    try { await history.remember(candidate); return true }
    catch { setNotice(t('候補は使えますが、生成の履歴には保存できませんでした。')); return false }
  }
  const copy = async () => {
    if (busy || error) return
    setBusy(true); setNotice('')
    try {
      await copySecret(candidate)
      const remembered = await remember()
      if (remembered) setNotice(t('コピーしました。クリップボードから{value}。', { value: clipboardClearPhrase(currentClipboardClearSeconds()) }))
    } catch { setNotice(t('コピーできませんでした。')) }
    finally { setBusy(false) }
  }
  const use = async () => {
    if (!onUse || busy || error) return
    setBusy(true); setNotice('')
    await remember()
    onUse(candidate)
  }
  const makeList = () => {
    try { setList(generatePasswordList(settings(), listCount)); setListError('') }
    catch (reason) { setList([]); setListError(failureText(reason, t('一覧を作れませんでした。'))) }
  }
  const copyListValue = async (value: string) => {
    if (busy) return
    setBusy(true); setNotice('')
    try { await copySecret(value); setNotice(t('コピーしました。クリップボードから{value}。', { value: clipboardClearPhrase(currentClipboardClearSeconds()) })) }
    catch { setNotice(t('コピーできませんでした。')) }
    finally { setBusy(false) }
  }
  const openHistory = async () => {
    if (busy) return
    setBusy(true); setNotice('')
    try { setHistoryItems(history ? await history.read() : []) }
    catch { setNotice(t('生成の履歴を読み取れませんでした。金庫を開き直してください。')) }
    finally { setBusy(false) }
  }
  const closeHistory = useCallback(() => {
    setHistoryItems(null)
    window.setTimeout(() => historyButton.current?.focus(), 0)
  }, [])
  return <section className="password-generator" aria-label={t('強いパスワードを作る')}>
    <div className={standalone ? 'modal-header' : 'generator-heading'}>
      {standalone ? <h2>{t('強いパスワードを作る')}</h2> : <div><WandSparkles size={17} /><strong>{t('強いパスワードを作る')}</strong></div>}
      <button type="button" className="icon-button" onClick={onClose} aria-label={t('パスワード生成を閉じる')}><X size={16} /></button>
    </div>
    <div className="generator-profile-bar">
      <label><span>{t('型')}</span><select aria-label={t('生成の型')} value={selectedProfileId} onChange={(event) => applyProfile(event.target.value)}>
        {!selectedProfileId && <option value="">{t('変更中（未保存）')}</option>}
        {profileState.profiles.map(profile => <option key={profile.id} value={profile.id}>{profile.id === STANDARD_GENERATOR_PROFILE_ID ? t(profile.name) : profile.name}{profileState.defaultProfileId === profile.id ? t('（既定）') : ''}</option>)}
      </select></label>
      <button ref={saveButton} type="button" className="secondary generator-profile-action" onClick={() => setSaveOpen(true)}>{t('型として残す')}</button>
      <button ref={manageButton} type="button" className="secondary generator-profile-action" onClick={() => setManageOpen(true)}>{t('型を管理')}</button>
    </div>
    <div className="generator-mode" role="group" aria-label={t('作り方')}>
      <button type="button" aria-pressed={mode === 'characters'} onClick={() => switchMode('characters')}>{t('文字')}</button>
      <button type="button" aria-label={t('単語（パスフレーズ）')} aria-pressed={mode === 'words'} onClick={() => switchMode('words')}>{t('単語')}<span className="generator-mode-word-detail">{t('（パスフレーズ）')}</span></button>
      <button type="button" aria-pressed={mode === 'pin'} onClick={() => switchMode('pin')}>{t('暗証番号（PIN）')}</button>
    </div>
    {siteRule && <div className="site-password-rule"><p>{t('このサイトの規則: {rules}', { rules: siteRule.rules })}</p><button type="button" className="secondary" onClick={generateForSite}>{t('この規則で作る')}</button></div>}
    <div className={mode === 'words' ? 'generated-value wrap' : 'generated-value'}><code>{visible ? candidate : '••••••••••••••••••••'}</code><button type="button" className="icon-button" onClick={() => setVisible(!visible)} aria-label={visible ? t('候補を隠す') : t('候補を表示')}>{visible ? <EyeOff size={16} /> : <Eye size={16} />}</button></div>
    <div className={`generator-strength ${strength.strength}`}><span />{t('{label}・{summary}', { label: strength.label, summary })}</div>
    {strengthReason && <div className="strength-reason">{strength.strength === 'weak' ? t('弱い理由') : t('理由')}: {strengthReason}</div>}
    {mode === 'characters' ? <>
      <label className="length-control">{t('長さ ')}<strong>{options.length}</strong><input type="range" min="12" max="64" value={options.length} onChange={(event) => change({ ...options, length: Number(event.target.value) })} /></label>
      <fieldset className="character-options"><legend>{t('使う文字')}</legend><label><input type="checkbox" checked={options.lowercase} onChange={(event) => change({ ...options, lowercase: event.target.checked })} />{t('小文字')}</label><label><input type="checkbox" checked={options.uppercase} onChange={(event) => change({ ...options, uppercase: event.target.checked })} />{t('大文字')}</label><label><input type="checkbox" checked={options.numbers} onChange={(event) => change({ ...options, numbers: event.target.checked })} />{t('数字')}</label><label><input type="checkbox" checked={options.symbols} onChange={(event) => change({ ...options, symbols: event.target.checked })} />{t('記号')}</label><label className="exclude-similar"><input type="checkbox" checked={options.excludeSimilar} onChange={(event) => change({ ...options, excludeSimilar: event.target.checked })} />{t('似た文字を除く ')}<span>{t('0/O/o・1/I/l/|')}</span></label></fieldset>
      <label className="generator-text-option">{t('使う記号')}<input value={options.symbolCharacters} onChange={(event) => change({ ...options, symbolCharacters: event.target.value })} placeholder={t('空なら記号なし')} /></label>
      <label className="generator-text-option">{t('除く文字')}<input value={options.excludedCharacters} onChange={(event) => change({ ...options, excludedCharacters: event.target.value })} placeholder={t('候補から外す文字')} /></label>
    </> : mode === 'words' ? <>
      <label className="length-control">{t('単語の数 ')}<strong>{words.words}</strong><input type="range" min="4" max="10" value={words.words} onChange={(event) => changeWords({ ...words, words: Number(event.target.value) })} /></label>
      <fieldset className="character-options"><legend>{t('区切りと足すもの')}</legend>
        <label className="separator-choice">{t('区切り')}<select value={words.separator} onChange={(event) => changeWords({ ...words, separator: event.target.value as PassphraseSeparator })}>{PASSPHRASE_SEPARATORS.map(item => <option key={item.value} value={item.value}>{t(item.label)}</option>)}</select></label>
        <label><input type="checkbox" checked={words.capitalize} onChange={(event) => changeWords({ ...words, capitalize: event.target.checked })} />{t('先頭を大文字')}</label>
        <label><input type="checkbox" checked={words.number} onChange={(event) => changeWords({ ...words, number: event.target.checked })} />{t('数字を1つ足す')}</label>
        <span className="passphrase-note">{t('英単語は EFF の 7,776 語の一覧（CC BY 3.0）から、端末の中でランダムに選びます。大文字や数字を求めるサイトでは「先頭を大文字」「数字を1つ足す」を入れてください。')}</span>
      </fieldset>
    </> : <>
      <label className="length-control">{t('桁数 ')}<strong>{pinLength}</strong><input type="range" min="4" max="12" value={pinLength} onChange={(event) => changePinLength(Number(event.target.value))} /></label>
      <p className="pin-note">{t('端末の暗証番号向けです。サイトのパスワードには使わないでください。')}</p>
    </>}
    {error && <p className="form-error" role="alert">{error}</p>}
    {notice && <p role="status" className="dialog-notice">{notice}</p>}
    {currentPassword && <p className="replace-note">{t('現在のパスワードは、下のボタンを押すまで変更されません。')}</p>}
    <div className="generator-tools" role="group" aria-label={t('候補の操作')}><button type="button" className="secondary regenerate-password" onClick={() => regenerate()}><RefreshCw size={16} />{t('もう一度作る')}</button><button type="button" className="secondary" aria-label={t('この候補をコピー')} title={t('写す（{value}）', { value: clipboardClearPhrase(currentClipboardClearSeconds()) })} disabled={busy || Boolean(error)} onClick={() => void copy()}><ClipboardCopy size={16} />{t('写す')}</button><button ref={historyButton} type="button" className="secondary" aria-label={t('生成の履歴を開く')} disabled={busy} onClick={() => void openHistory()}><History size={16} />{t('生成の履歴')}</button></div>
    {onUse && <button type="button" className="primary wide" disabled={busy || Boolean(error)} onClick={() => void use()}><Check size={16} />{t('この候補を使用')}</button>}
    <details className="generator-list" onToggle={(event) => { if (!event.currentTarget.open) { setList([]); setListError('') } }}>
      <summary>{t('まとめて作る')}</summary>
      <div className="generator-list-controls">
        <label>{t('作る数')}<input type="number" min={PASSWORD_LIST_MIN} max={PASSWORD_LIST_MAX} value={listCount} onChange={(event) => setListCount(Number(event.target.value))} /></label>
        <button type="button" className="secondary" disabled={Boolean(error)} onClick={makeList}>{t('一覧を作る')}</button>
      </div>
      <p className="generator-list-note">{t('今の設定で、重ならない{PASSWORD_LIST_MIN}〜{PASSWORD_LIST_MAX}個を作ります。生成の履歴には残らず、閉じると消えます。{value}', { PASSWORD_LIST_MIN, PASSWORD_LIST_MAX, value: visible ? '' : t('値は上の目のボタンで表示します。') })}</p>
      {listError && <p className="form-error" role="alert">{listError}</p>}
      {list.length > 0 && <ol className="generator-list-values" aria-label={t('まとめて作った候補')}>
        {list.map((value, index) => <li key={value}><code>{visible ? value : '••••••••••••'}</code><button type="button" className="icon-button" aria-label={t('{value}番目をコピー', { value: index + 1 })} title={t('写す（{value}）', { value: clipboardClearPhrase(currentClipboardClearSeconds()) })} disabled={busy} onClick={() => void copyListValue(value)}><ClipboardCopy size={14} /></button></li>)}
      </ol>}
    </details>
    {historyItems && <GeneratedPasswordHistoryDialog items={historyItems} onDelete={async (id) => {
      if (!history) return
      setHistoryItems(await history.remove(id))
    }} onClear={async () => {
      if (history) await history.clear()
      setHistoryItems([])
    }} onClose={closeHistory} />}
    {saveOpen && <PasswordGeneratorProfileSaveDialog onSave={saveProfile} onClose={closeSave} />}
    {manageOpen && <PasswordGeneratorProfileDialog state={profileState} onRename={renameProfile} onDelete={deleteProfile} onSetDefault={defaultProfile} onClose={closeManage} />}
  </section>
}
