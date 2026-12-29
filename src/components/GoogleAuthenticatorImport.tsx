import { failureText } from '../i18n/failureText'
import { ClipboardPaste, QrCode, RotateCcw } from 'lucide-react'
import { useRef, useState } from 'react'
import {
  appendGoogleAuthenticatorMigration,
  mergeGoogleAuthenticatorImportChoices,
  planGoogleAuthenticatorImport,
  type GoogleAuthenticatorImportChoice,
  type GoogleAuthenticatorMigrationSession,
} from '../features/import/googleAuthenticatorMigration'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { QrScanner } from './QrScanner'
import { t } from '../i18n/index.ts'

interface ImportProps {
  existing: VaultEntry[]
  canWriteShared: boolean
  onImport: (choices: GoogleAuthenticatorImportChoice[]) => Promise<void>
}

interface ReviewProps {
  choices: GoogleAuthenticatorImportChoice[]
  scanned: number
  remaining: number
  batchSize: number
  canWriteShared: boolean
  busy: boolean
  onChange: (choices: GoogleAuthenticatorImportChoice[]) => void
  onImport: () => Promise<void>
  onReset: () => void
}

export function GoogleAuthenticatorMigrationReview({ choices, scanned, remaining, batchSize, canWriteShared, busy,
  onChange, onImport, onReset }: ReviewProps) {
  const update = (id: string, values: Partial<Pick<GoogleAuthenticatorImportChoice, 'included' | 'space' | 'targetMode'>>) =>
    onChange(choices.map(choice => choice.id === id ? { ...choice, ...values } : choice))
  const selected = choices.filter(choice => choice.included)
  return <div className="authenticator-review">
    <div className="authenticator-progress" role="status">
      <strong>{t('{batchSize}枚中{scanned}枚を読み取り{value}', { batchSize, scanned, value: remaining > 0 ? t('・残り{remaining}枚', { remaining }) : t('・すべて読み取り済み') })}</strong>
      <span>{t('{count}件のアカウント', { count: choices.length })}</span>
    </div>
    <div className="import-table-wrap authenticator-table"><table>
      <thead><tr><th>{t('アカウント')}</th><th>{t('ワンタイム')}</th><th>{t('取り込み先')}</th></tr></thead>
      <tbody>{choices.map(choice => <tr key={choice.id}>
        <td><strong>{choice.issuer || t('発行元なし')}</strong><small>{choice.account}</small></td>
        <td><strong>{choice.type === 'totp' ? 'TOTP' : 'HOTP'}</strong><small>{t('{digits}桁・{algorithm}', { digits: choice.digits, algorithm: choice.algorithm })}</small></td>
        <td><label><input type="checkbox" checked={choice.included} disabled={busy || choice.alreadyPresent}
          onChange={event => update(choice.id, { included: event.target.checked })} />
          {choice.alreadyPresent ? t('同じワンタイムを登録済み') : !choice.targetEntryId ? t('新しいログインを作成') : null}</label>
          {choice.targetEntryId && !choice.alreadyPresent && <select aria-label={t('{value}の取り込み先', { value: choice.issuer || choice.account })} value={choice.targetMode}
            disabled={busy} onChange={event => update(choice.id, { targetMode: event.target.value as 'existing' | 'new' })}>
            <option value="existing">{t('既存の「{targetTitle}」のワンタイムを{value}', { targetTitle: choice.targetTitle ?? '', value: choice.replacesExistingOtp ? t('置き換え') : t('追加') })}</option>
            <option value="new">{t('新しいログインを作成')}</option>
          </select>}
          {choice.targetMode === 'new' && choice.included && canWriteShared && <select aria-label={t('{value}の保存先', { value: choice.issuer || choice.account })} value={choice.space}
            disabled={busy} onChange={event => update(choice.id, { space: event.target.value as SpaceKind })}>
            <option value="personal">{t('個人')}</option><option value="shared">{t('共有')}</option>
          </select>}
        </td>
      </tr>)}</tbody>
    </table></div>
    <div className="authenticator-actions">
      <button type="button" className="secondary" disabled={busy} onClick={onReset}><RotateCcw size={16} />{t('読み取りをやり直す')}</button>
      {remaining > 0 && <small>{t('残りの移行QRを続けて読み取ってください。')}</small>}
      <button type="button" className="primary" disabled={busy || remaining > 0 || selected.length === 0} onClick={() => void onImport()}>
        {busy ? t('保存中…') : t('選んだ{count}件を取り込む', { count: selected.length })}
      </button>
    </div>
  </div>
}

export function GoogleAuthenticatorImport({ existing, canWriteShared, onImport }: ImportProps) {
  const [session, setSession] = useState<GoogleAuthenticatorMigrationSession | null>(null)
  const [choices, setChoices] = useState<GoogleAuthenticatorImportChoice[]>([])
  const [pasted, setPasted] = useState('')
  const [scannerOpen, setScannerOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const reviewedEntries = useRef<VaultEntry[] | null>(null)

  const accept = (text: string) => {
    setError('')
    const next = appendGoogleAuthenticatorMigration(session, text)
    if (!reviewedEntries.current) reviewedEntries.current = existing
    const planned = planGoogleAuthenticatorImport(next.accounts, existing, canWriteShared)
    setSession(next)
    setChoices(previous => mergeGoogleAuthenticatorImportChoices(planned, previous))
  }
  const readPasted = () => {
    const value = pasted
    setPasted('')
    try { accept(value) }
    catch (reason) { setError(failureText(reason, t('移行文字列を読み取れませんでした。'))) }
  }
  const reset = () => {
    setSession(null); setChoices([]); setPasted(''); setError(''); setScannerOpen(false); reviewedEntries.current = null
  }
  const submit = async () => {
    if (!session || session.remaining > 0 || busy || !choices.some(choice => choice.included)) return
    if (reviewedEntries.current !== existing) {
      setError(t('金庫が変更されました。移行QRを読み直して、取り込み先を確認してください。'))
      return
    }
    setBusy(true); setError('')
    try {
      await onImport(choices.filter(choice => choice.included))
      reset()
    } catch (reason) {
      setError(failureText(reason, t('ワンタイムを保存できませんでした。')))
    } finally { setBusy(false) }
  }

  return <section className="authenticator-import" aria-labelledby="authenticator-import-title">
    <div className="authenticator-heading">
      <div><h3 id="authenticator-import-title">{t('Google Authenticatorから取り込む')}</h3>
        <p>{t('「アカウントを移行」で表示したQRを読み取ります。種の値は表示しません。取り込み後は画像と移行文字列を保持しません。')}</p></div>
      <button type="button" className="secondary" disabled={busy} onClick={() => setScannerOpen(true)}><QrCode size={17} />{t('移行QRを読み取る')}</button>
    </div>
    <details className="authenticator-paste"><summary><ClipboardPaste size={16} />{t('移行文字列を貼り付ける')}</summary>
      <label>{t('otpauth-migration:// の文字列')}
        <textarea value={pasted} disabled={busy} rows={2} autoCapitalize="none" autoCorrect="off" spellCheck={false}
          onChange={event => setPasted(event.target.value)} /></label>
      <button type="button" className="secondary" disabled={busy || !pasted.trim()} onClick={readPasted}>{t('貼り付けた文字を読む')}</button>
    </details>
    {error && <p className="form-error" role="alert">{error}</p>}
    {session && <GoogleAuthenticatorMigrationReview choices={choices} scanned={session.scanned} remaining={session.remaining}
      batchSize={session.batchSize} canWriteShared={canWriteShared} busy={busy} onChange={setChoices} onImport={submit} onReset={reset} />}
    {scannerOpen && <QrScanner title={t('Google Authenticatorの移行QRを読み取る')}
      hint={t('Google Authenticatorの「アカウントを移行」で表示したQRを、カメラまたは画像から読み取ります。複数枚のときは1枚ずつ続けて読み取ります。')}
      onResult={async text => { accept(text); setPasted(''); setScannerOpen(false) }} onClose={() => setScannerOpen(false)} />}
  </section>
}
