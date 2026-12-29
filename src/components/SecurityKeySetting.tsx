import { failureText } from '../i18n/failureText'
import { confirmAction } from '../core/confirmAction'
import { FileKey2, Usb } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { loadRememberedKeyFile, type RememberedKeyFile } from '../features/keyfile/rememberedKeyFile'
import {
  readSecurityKeyRecord,
  registerSecurityKeyForVault,
  removeSecurityKey,
  securityKeySummaries,
  securityKeyUnlockAvailable,
  type SecurityKeySummary,
} from '../features/security/securityKeyUnlock'
import type { LocalVaultUnlockTarget } from '../storage/vaultPersistence'
import { getFormatLocale, t } from '../i18n'

function readSummaries(target: LocalVaultUnlockTarget): SecurityKeySummary[] {
  try {
    const record = readSecurityKeyRecord(target.vaultId)
    return record?.userId === target.userId ? securityKeySummaries(record) : []
  } catch { return [] }
}

/**
 * Security settings section for YubiKey (FIDO2) unlock on this device. Registering checks the main passphrase and
 * key file once, then asks for a touch and the key's PIN. The same key is registered once on each PC it opens.
 */
export function SecurityKeySetting({ target }: { target: LocalVaultUnlockTarget }) {
  const [keys, setKeys] = useState<SecurityKeySummary[]>(() => readSummaries(target))
  const [label, setLabel] = useState(() => t('セキュリティキー'))
  const [rememberedKeyFile, setRememberedKeyFile] = useState<RememberedKeyFile | null>(null)
  const [keyFile, setKeyFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const passphrase = useRef<HTMLInputElement>(null)
  const available = securityKeyUnlockAvailable()

  useEffect(() => { setKeys(readSummaries(target)) }, [target.vaultId, target.userId])
  useEffect(() => {
    let mounted = true
    void loadRememberedKeyFile().then(value => { if (mounted) setRememberedKeyFile(value) }).catch(() => undefined)
    return () => { mounted = false }
  }, [])

  const register = async () => {
    if (busy) return
    setError(''); setNotice('')
    const value = passphrase.current?.value ?? ''
    if (!value) { setError(t('金庫パスフレーズを入力してください。')); return }
    let chosen: unknown = rememberedKeyFile?.value ?? null
    if (keyFile) {
      try { chosen = JSON.parse(await keyFile.text()) as unknown } catch { setError(t('key ファイルを読み込めませんでした。')); return }
    }
    if (!chosen) { setError(t('解錠に使う key ファイルを選んでください。')); return }
    if (passphrase.current) passphrase.current.value = ''
    setBusy(true)
    try {
      setKeys(await registerSecurityKeyForVault(value, chosen, target, label))
      setNotice(t('セキュリティキーを登録しました。次からはロック画面の「セキュリティキーで開く」で開けます。'))
    } catch (caught) {
      setError(caught instanceof DOMException && caught.name === 'NotAllowedError'
        ? t('セキュリティキーの確認が取り消されたか、時間切れになりました。')
        : failureText(caught, t('セキュリティキーを登録できませんでした。')))
    } finally { setBusy(false) }
  }

  const remove = async (key: SecurityKeySummary) => {
    if (!await confirmAction(t('「{label}」を外します。この端末では、その鍵で開けなくなります。よろしいですか？', { label: key.label }))) return
    try { removeSecurityKey(target.vaultId, key.credentialId); setKeys(readSummaries(target)); setNotice(t('セキュリティキーを外しました。')) }
    catch { setError(t('セキュリティキーを外せませんでした。')) }
  }

  return <section className="security-key-setting emergency-access-setting" aria-labelledby="security-key-title">
    <h3 id="security-key-title"><Usb size={16} aria-hidden="true" /> {keys.length > 0 ? t('セキュリティキー（{count} 本）', { count: keys.length }) : t('セキュリティキー（なし）')}</h3>
    <p>{t('YubiKey などの FIDO2 の鍵に触れて、鍵の PIN を入れるだけで、この端末の金庫が開きます（パスフレーズと key ファイルは要りません）。同じ鍵を、使う PC ごとに 1 回ずつ登録します。予備の鍵も登録しておくと、なくした時に困りません。')}</p>
    {keys.length > 0 && <ul className="security-key-list">{keys.map(key => <li key={key.credentialId}>
      <span><strong>{key.label}</strong>
        <small>{t('登録：{date}', { date: new Date(key.createdAt).toLocaleString(getFormatLocale()) })} · {key.lastUsedAt ? t('最後に使用：{date}', { date: new Date(key.lastUsedAt).toLocaleString(getFormatLocale()) }) : t('まだ使われていません')}</small></span>
      <button type="button" className="secondary" disabled={busy} onClick={() => remove(key)}>{t('外す')}</button>
    </li>)}</ul>}
    {!available
      ? <p className="breach-result settings-availability" role="status">{t('この画面ではセキュリティキーを使えません（安全な接続の画面とブラウザの対応が要ります）。')}</p>
      : <div className="form-grid security-key-register">
        <label>{t('鍵の名前')}<input value={label} maxLength={60} onChange={(event) => setLabel(event.target.value)} /></label>
        <label>{t('金庫パスフレーズ')}<input ref={passphrase} type="password" autoComplete="current-password" /></label>
        {rememberedKeyFile && !keyFile
          ? <p><small>{t('記憶済みの key ファイルで確かめます。')}</small></p>
          : <label className={`keyfile-drop settings-file-picker${keyFile ? ' has-file' : ''}`}>
            <FileKey2 size={20} aria-hidden="true" />
            <span title={keyFile?.name}>{keyFile?.name ?? t('key ファイルを選ぶ')}</span>
            <small>{t('.kvkey ファイル')}</small>
            <input type="file" aria-label={t('key ファイルを選ぶ')} accept=".kvkey,application/json"
              onChange={event => setKeyFile(event.target.files?.[0] ?? null)} />
          </label>}
        <button type="button" className="secondary" disabled={busy || !label.trim()} onClick={() => void register()}>
          {busy ? t('鍵に触れて、PIN を入れてください…') : t('セキュリティキーを登録する')}</button>
      </div>}
    {error && <p className="form-error" role="alert">{error}</p>}
    {notice && <p className="breach-result clear" role="status">{notice}</p>}
  </section>
}
