import { invoke } from '@tauri-apps/api/core'
import { useState, type FormEvent } from 'react'
import { z } from 'zod'
import { downloadVaultExport } from '../features/export/vaultExport'
import { noteActivity } from '../features/vault/activityLog'
import { t } from '../i18n'
import { nativeText } from '../i18n/nativeText'

type Card = { serial: number; occupied: boolean }
const publicEnrollment = z.object({
  serial: z.number().int().min(0).max(0xffffffff),
  fingerprint: z.array(z.number().int().min(0).max(255)).length(32),
  companyName: z.string().trim().min(1).max(256),
  certificate: z.array(z.number().int().min(0).max(255)).min(1).max(8192).nullable(),
})
type PublicEnrollment = z.infer<typeof publicEnrollment>
type RestoredEnrollment = { key_fingerprint: number[]; company_name: string; certificate: number[] }
type Enrollment = {
  key_fingerprint: number[]
  certificate: { Ok: number[] } | { Err: string }
}

function signingError(error: unknown) {
  const code = typeof error === 'string' ? error : ''
  if (code.startsWith('PIN_WRONG:')) {
    return t('PIV PIN を確認してください。残り {tries} 回です。', { tries: code.slice('PIN_WRONG:'.length) })
  }
  if (code === 'PIN_LAST_ATTEMPT') return t('PIN を試せる回数が残り 1 回のため、ここでは試しません。YubiKey の管理アプリで PIN を確かめてから、もう一度お試しください。')
  if (code === 'PIN_LOCKED') return t('YubiKey の PIN が止まっています。YubiKey の管理アプリで PUK を使って解除してください。')
  if (code === 'CARD_ERROR:PIV_NOT_MATCHED') return t('選んだ YubiKey を接続してください。')
  if (code === 'CARD_ERROR:PIV_SLOT_OCCUPIED') return t('この YubiKey の 9c 枠は使用中です。')
  if (code === 'CARD_ERROR:PIV_CERTIFICATE_MISMATCH') return t('カードの証明書が 9c の鍵または会社名と一致しません。')
  if (code === 'CARD_ERROR:PIV_CERTIFICATE_WRITE') return t('カードに証明書を保存できませんでした。再試行してください。')
  if (code === 'CARD_ERROR:PIV_FACTORY_PIN') return t('先に出荷時の PIV PIN を変更してください。')
  if (code === 'BAD_REQUEST:PIV_MANAGEMENT_INPUT') return t('YubiKey の管理鍵を16進数で入力してください。')
  if (code === 'COMPANY_SIGNING_TIMESTAMP_URL') return t('タイムスタンプの送り先には HTTPS の URL を入力してください。')
  if (code === 'COMPANY_SIGNING_OUTPUT') return t('署名済みセットアップを保存できませんでした。新しい .exe ファイル名を選んでください。')
  if (/^(更新目録|署名付きの更新目録|セットアップ|署名したセットアップ|このセットアップ|Windows のセットアップ|Windows がセットアップ)/.test(code)) return nativeText(code)
  return t('社内の署名を設定できませんでした。')
}

// Public certificate material only. PINs and management keys never enter storage.
function restoreEnrollment(storageKey: string): PublicEnrollment | null {
  try {
    const stored = localStorage.getItem(storageKey)
    return stored && stored.length <= 32768 ? publicEnrollment.parse(JSON.parse(stored)) : null
  } catch {
    return null
  }
}

export default function CompanySigningSettings({ organizationId, userId }: { organizationId: string; userId: string }) {
  const storageKey = `key-vault:company-signing:${organizationId}/${userId}`
  const [cards, setCards] = useState<Card[] | null>(null)
  const [serial, setSerial] = useState<number | null>(null)
  const [companyName, setCompanyName] = useState('')
  const [pin, setPin] = useState('')
  const [managementKey, setManagementKey] = useState('')
  const [timestampUrl, setTimestampUrl] = useState('')
  const [signed, setSigned] = useState(false)
  const [enrollment, setEnrollment] = useState(() => restoreEnrollment(storageKey))
  const [saveFailed, setSaveFailed] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const selectedCard = cards?.find(card => card.serial === serial)
  const certificate = enrollment?.certificate
  const pendingKey = enrollment && !certificate ? enrollment : null

  const refreshCards = async () => {
    setError('')
    setBusy(true)
    try {
      const cards = await invoke<Card[]>('company_signing_cards')
      setCards(cards)
      setSerial(cards.length === 1 ? cards[0]!.serial : null)
    } catch (error) {
      setError(signingError(error))
    } finally {
      setBusy(false)
    }
  }

  const saveEnrollment = (next: PublicEnrollment) => {
    setEnrollment(next)
    try {
      localStorage.setItem(storageKey, JSON.stringify(next))
      setSaveFailed(false)
    } catch {
      setSaveFailed(true)
    }
  }

  const readCertificate = async () => {
    if (busy || !selectedCard?.occupied) return
    setBusy(true)
    setError('')
    try {
      const result = await invoke<RestoredEnrollment | null>('company_signing_read_card', { serial: selectedCard.serial })
      if (!result) {
        setError(t('この YubiKey の 9c 枠に証明書がありません。'))
        return
      }
      saveEnrollment(publicEnrollment.parse({
        serial: selectedCard.serial, fingerprint: result.key_fingerprint,
        companyName: result.company_name, certificate: result.certificate,
      }))
    } catch (error) {
      setError(signingError(error))
    } finally {
      setBusy(false)
    }
  }

  const enroll = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (busy || (!pendingKey && (!selectedCard || selectedCard.occupied))) return
    setBusy(true)
    setError('')
    setPin('')
    setManagementKey('')
    try {
      const requestSerial = pendingKey?.serial ?? selectedCard!.serial
      const requestName = pendingKey?.companyName ?? companyName.trim()
      const result = await invoke<Enrollment | null>('company_signing_enroll', {
        serial: requestSerial, companyName: requestName, pin,
        managementKey: managementKey || null, keyFingerprint: pendingKey?.fingerprint ?? null,
      })
      if (!result) return
      const next: PublicEnrollment = {
        serial: requestSerial, fingerprint: result.key_fingerprint, companyName: requestName,
        certificate: 'Ok' in result.certificate ? result.certificate.Ok : null,
      }
      saveEnrollment(next)
      if ('Err' in result.certificate) setError(signingError(result.certificate.Err))
    } catch (error) {
      setError(signingError(error))
    } finally {
      setBusy(false)
    }
  }

  const signSetup = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (busy || !enrollment?.certificate) return
    setBusy(true)
    setError('')
    setSigned(false)
    setPin('')
    try {
      const digest = await invoke<string | null>('company_signing_sign_setup', {
        serial: enrollment.serial, keyFingerprint: enrollment.fingerprint, pin,
        timestampUrl: timestampUrl.trim() || null,
      })
      if (!digest) return
      noteActivity({
        kind: 'company-setup-signed', entryTitle: `${userId} · ${digest}`,
      })
      setSigned(true)
    } catch (error) {
      setError(signingError(error))
    } finally {
      setBusy(false)
    }
  }

  return <section className="company-signing-setting" aria-labelledby="company-signing-title">
    <h3 id="company-signing-title">{t('社内の署名')}</h3>
    {certificate ? <>
      <button type="button" className="secondary" onClick={() => downloadVaultExport(
        { bytes: Uint8Array.from(certificate), mediaType: 'application/pkix-cert' }, 'kagihub-company.cer',
      )}>{t('証明書を書き出す (.cer)')}</button>
      <form onSubmit={event => void signSetup(event)}>
        <fieldset disabled={busy}>
          <label>{t('YubiKey の PIV PIN')}<input type="password" autoComplete="off" required minLength={6} maxLength={8} value={pin} onChange={event => setPin(event.target.value)} /></label>
          <label>{t('タイムスタンプの送り先（任意）')}<input type="url" value={timestampUrl} onChange={event => setTimestampUrl(event.target.value)} /></label>
          <button type="submit" className="secondary">{t('セットアップを選んで署名する')}</button>
        </fieldset>
      </form>
      {signed && <p role="status">{t('署名済みセットアップを保存しました。社内の共有フォルダーから配布してください。')}</p>}
    </> : <>
      {!pendingKey && <button type="button" className="secondary" disabled={busy} onClick={() => void refreshCards()}>{t('YubiKey を探す')}</button>}
      {cards?.length === 0 && <p role="status">{t('社内署名の鍵を作るには YubiKey が必要です。')}</p>}
      {(pendingKey || Boolean(cards?.length)) && <form onSubmit={event => void enroll(event)}>
        <fieldset disabled={busy}>
          {!pendingKey && <>
            <label>{t('YubiKey')}<select required value={serial ?? ''} onChange={event => setSerial(event.target.value ? Number(event.target.value) : null)}>
              <option value="">{t('YubiKey を選ぶ')}</option>
              {cards?.map(card => <option key={card.serial} value={card.serial}>
                {card.occupied ? t('{serial}（9c 枠は使用中）', { serial: card.serial }) : card.serial}
              </option>)}
            </select></label>
          </>}
          {selectedCard?.occupied && !pendingKey
            ? <button type="button" className="secondary" onClick={() => void readCertificate()}>{t('カードから証明書を読み込む')}</button>
            : <>
              {!pendingKey && <label>{t('証明書に載せる会社名')}<input required maxLength={64} value={companyName} onChange={event => setCompanyName(event.target.value)} /></label>}
              <label>{t('YubiKey の管理鍵（必要な場合）')}<input type="password" autoComplete="off" maxLength={64} value={managementKey} onChange={event => setManagementKey(event.target.value)} /></label>
              <label>{t('YubiKey の PIV PIN')}<input type="password" autoComplete="off" required minLength={6} maxLength={8} value={pin} onChange={event => setPin(event.target.value)} /></label>
              <button type="submit" className="secondary" disabled={!pendingKey && (!selectedCard || selectedCard.occupied)}>
                {pendingKey ? t('証明書の作成を再試行する') : t('鍵と証明書を作る')}
              </button>
            </>}
        </fieldset>
      </form>}
    </>}
    {error && <p role="alert" className="breach-error">{error}</p>}
    {saveFailed && <p role="alert" className="breach-error">{t('作成状況を保存できませんでした。この画面を閉じる前に操作を続けてください。')}</p>}
  </section>
}
