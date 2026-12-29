import { useEffect, useRef, useState } from 'react'
import { Download, Trash2 } from 'lucide-react'
import type { EntryAttachment, VaultEntry } from '../features/vault/types'
import { clientCertificateDesktopAvailable, installClientCertificate, isClientCertificateInstalled, readRemoveCertificatesOnLock, removeClientCertificate, writeRemoveCertificatesOnLock } from '../features/vault/clientCertificate'
import { itemFieldValue } from '../features/vault/itemKinds'
import { t } from '../i18n'
import { nativeText } from '../i18n/nativeText'

interface Props { entry: VaultEntry; onReadAttachment?: (attachment: EntryAttachment) => Promise<Uint8Array>; onImport?: (file: File) => Promise<void> }
const isPfx = (attachment: EntryAttachment) => /\.(pfx|p12)$/i.test(attachment.name)

export function ClientCertificateSection({ entry, onReadAttachment, onImport }: Props) {
  const picker = useRef<HTMLInputElement>(null)
  const fingerprint = itemFieldValue(entry, 'certificate-fingerprint')
  const password = itemFieldValue(entry, 'certificate-password')
  const attachment = entry.attachments?.find(isPfx)
  const [installed, setInstalled] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [removeOnLock, setRemoveOnLock] = useState<boolean | null>(null)
  useEffect(() => {
    if (!clientCertificateDesktopAvailable()) return
    let active = true
    void readRemoveCertificatesOnLock().then(value => {
      if (active) setRemoveOnLock(value)
    }).catch(error => {
      if (active) setMessage(nativeText(String(error)))
    })
    return () => { active = false }
  }, [])
  useEffect(() => {
    if (!clientCertificateDesktopAvailable() || !fingerprint) { setInstalled(false); return }
    let active = true
    void isClientCertificateInstalled(fingerprint).then(value => { if (active) setInstalled(value) }).catch(error => { if (active) setMessage(nativeText(String(error))) })
    return () => { active = false }
  }, [fingerprint])
  const choose = async (file?: File) => {
    if (!file || !onImport) return
    setBusy(true); setMessage('')
    try { await onImport(file); setMessage(t('証明書を読み込みました。')) } catch (error) { setMessage(nativeText(error instanceof Error ? error.message : String(error))) }
    finally { setBusy(false); if (picker.current) picker.current.value = '' }
  }
  const install = async () => {
    if (!attachment || !onReadAttachment) return
    setBusy(true); setMessage('')
    try { await installClientCertificate(await onReadAttachment(attachment), password); setInstalled(true); setMessage(t('この PC の Windows に入れました。')) } catch (error) { setMessage(nativeText(error instanceof Error ? error.message : String(error))) }
    finally { setBusy(false) }
  }
  const remove = async () => {
    setBusy(true); setMessage('')
    try {
      // false: the copy in Windows was not put there by Key Vault (e.g. the bank's page), so it is left alone.
      if (await removeClientCertificate(fingerprint)) { setInstalled(false); setMessage(t('Windows から外しました。')) }
      else setMessage(t('この証明書は鍵ハブが入れた物ではないので、外しませんでした。Windows の証明書の管理から外してください。'))
    } catch (error) { setMessage(nativeText(error instanceof Error ? error.message : String(error))) }
    finally { setBusy(false) }
  }
  const updateRemoveOnLock = async (enabled: boolean) => {
    setBusy(true); setMessage('')
    try {
      await writeRemoveCertificatesOnLock(enabled)
      setRemoveOnLock(enabled)
    } catch (error) {
      setMessage(nativeText(String(error)))
    } finally {
      setBusy(false)
    }
  }
  return <div className="detail-section client-certificate-section"><h3>{t('電子証明書')}</h3>
    <p className="field-hint">{t('銀行が Edge の頁で秘密鍵を取り出し不可にして発行した証明書は取り込めません。取り出しを許して発行した証明書か、銀行から渡された pfx / p12 を使ってください。')}</p>
    <input ref={picker} hidden type="file" accept=".pfx,.p12,application/x-pkcs12" onChange={event => void choose(event.target.files?.[0])} />
    <div className="button-row"><button type="button" className="secondary" disabled={busy || !onImport} onClick={() => picker.current?.click()}><Download size={16} />{attachment ? t('pfx / p12 を入れ直す') : t('pfx / p12 を読み込む')}</button>
      {clientCertificateDesktopAvailable() && (installed ? <button type="button" className="secondary" disabled={busy || !fingerprint} onClick={() => void remove()}><Trash2 size={16} />{t('Windows から外す')}</button> : <button type="button" className="secondary" disabled={busy || !attachment} onClick={() => void install()}>{t('この PC の Windows に入れる')}</button>)}</div>
    {clientCertificateDesktopAvailable() && <label className="checkbox-row"><input type="checkbox" checked={removeOnLock === true} disabled={busy || removeOnLock === null} onChange={event => void updateRemoveOnLock(event.target.checked)} />{t('金庫を閉じたら、この金庫から Windows に入れた証明書を外す')}</label>}
    {message && <p role="status" className="field-hint">{message}</p>}
  </div>
}
