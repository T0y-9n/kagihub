import { useCopied } from './useCopied'
import { failureText } from '../i18n/failureText'
import { Check, CloudCog, Copy, Download, FileKey2, ServerCog, ShieldCheck, Upload, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { getFormatLocale, getLocale, t } from '../i18n'
import { LegacySyncWrapMismatch, UnverifiedRecipientProof, type VaultSyncResult } from '../sync/vaultSync'
import { copySecret } from '../features/security/clipboardGuard'
import {
  bootstrapEnvironmentText,
  type BootstrapProfile,
  defaultSyncBaseUrl,
  downloadInitialSetupPackage,
  downloadOwnerSigningCandidate,
  ownerSigningFingerprint,
  validateInitialSetupPackage,
  type InitialSetupPackageV1,
  type OwnerSigningCandidate,
} from '../sync/bootstrapPackage'

type Panel = 'bootstrap' | 'connect'

export function BootstrapCredentialResultDialog({ result, onClose }: {
  result: NonNullable<VaultSyncResult['bootstrapCredentialReplaced']>
  onClose: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => { if (dialog.current && !dialog.current.open) dialog.current.showModal() }, [])
  const completedAt = new Intl.DateTimeFormat(getFormatLocale(), { dateStyle: 'medium', timeStyle: 'medium' })
    .format(new Date(result.replacedAt))
  return <dialog ref={dialog} className="modal bootstrap-result" aria-labelledby="bootstrap-result-title"
    onCancel={event => { event.preventDefault(); onClose() }}>
    <div className="modal-header"><h2 id="bootstrap-result-title">{t('初回同期が完了しました')}</h2></div>
    <p role="status">{t('最初の設定の接続情報を入れ替えました。古い設定ファイルはもう使えません')}</p>
    <dl className="bootstrap-summary">
      <div><dt>{t('同期先')}</dt><dd>{result.baseUrl}</dd></div>
      <div><dt>{t('入れ替えた時刻')}</dt><dd><time dateTime={result.replacedAt}>{completedAt}</time></dd></div>
    </dl>
    <div className="modal-actions"><button type="button" className="primary" onClick={onClose}>{t('閉じる')}</button></div>
  </dialog>
}

export function SyncSettingsDialog({ onCreateSetup, onReadSigningCandidate, onConfirmOwnerSigner, onConnect, onSyncNow, serverRolledBack, onAcceptRestored, onClose }: {
  onCreateSetup: (profile: BootstrapProfile) => Promise<InitialSetupPackageV1>
  onReadSigningCandidate?: () => Promise<OwnerSigningCandidate>
  onConfirmOwnerSigner: (value: unknown, fingerprint: string) => Promise<void>
  onConnect: (baseUrl: string, token: string, setup?: InitialSetupPackageV1) => Promise<void>
  onSyncNow?: () => Promise<string>
  /** Synchronization is stopped because the server holds an older state than this device knew. */
  serverRolledBack?: boolean
  /** Present for the owner only. */
  onAcceptRestored?: () => void
  onClose: () => void
}) {
  const [panel, setPanel] = useState<Panel>('bootstrap')
  const [baseUrl, setBaseUrl] = useState(() => defaultSyncBaseUrl(location.origin))
  const [token, setToken] = useState('')
  const [organizationName, setOrganizationName] = useState('')
  const [ownerEmail, setOwnerEmail] = useState('')
  const [ownerDisplayName, setOwnerDisplayName] = useState('Owner')
  const [ownerDeviceName, setOwnerDeviceName] = useState('Owner PC')
  const [setupPackage, setSetupPackage] = useState<InitialSetupPackageV1 | null>(null)
  const [message, setMessage] = useState<string | LegacySyncWrapMismatch>('')
  const [success, setSuccess] = useState(false)
  const { copied, failed, copy: runCopy } = useCopied(2000)
  const [busy, setBusy] = useState(false)
  const [signingCandidate, setSigningCandidate] = useState<{ candidate: OwnerSigningCandidate; fingerprint: string } | null>(null)
  const [ownerSignerFile, setOwnerSignerFile] = useState<File>()
  const [ownerSignerFingerprint, setOwnerSignerFingerprint] = useState('')

  const generate = async () => {
    setBusy(true); setMessage(''); setSuccess(false)
    try {
      const generated = await onCreateSetup({ organizationName, ownerEmail, ownerDisplayName, ownerDeviceName, syncBaseUrl: baseUrl, allowedOrigin: location.origin })
      setSetupPackage(generated); setToken(''); setSuccess(true); setMessage(t('設定ファイルを作成しました。サーバーの初回設定にだけ使用してください。'))
    } catch (error) { setMessage(failureText(error, t('設定ファイルを作成できませんでした。'))) }
    finally { setBusy(false) }
  }
  const showFingerprint = async () => {
    if (!onReadSigningCandidate) return
    setBusy(true); setSigningCandidate(null); setMessage(''); setSuccess(false)
    try {
      const candidate = await onReadSigningCandidate()
      setSigningCandidate({ candidate, fingerprint: await ownerSigningFingerprint(candidate.signingKey.publicKey) })
    }
    catch { setMessage(t('この管理者端末の署名鍵を確認できませんでした。')) }
    finally { setBusy(false) }
  }
  const importPackage = async (file?: File) => {
    if (!file) return
    setMessage(''); setSuccess(false)
    try {
      const imported = validateInitialSetupPackage(JSON.parse(await file.text()) as unknown)
      setSetupPackage(imported); setBaseUrl(imported.syncBaseUrl); setPanel('bootstrap'); setSuccess(true); setMessage(t('設定ファイルを読み込みました。端末トークンは画面に表示しません。'))
    } catch (error) { setMessage(failureText(error, t('設定ファイルを読み込めませんでした。'))) }
  }
  const copyEnvironment = async () => {
    if (!setupPackage) return
    // This text carries the device token.
    await runCopy(() => copySecret(bootstrapEnvironmentText(setupPackage)))
  }
  const connect = async (packageValue?: InitialSetupPackageV1) => {
    const targetUrl = packageValue?.syncBaseUrl ?? baseUrl
    const targetToken = packageValue?.bootstrap.ownerDeviceToken ?? token
    setBusy(true); setMessage(''); setSuccess(false)
    try {
      await onConnect(targetUrl, targetToken, packageValue)
      setToken(''); setSetupPackage(null); setSuccess(true); setMessage(t('同期サーバーへ接続し、暗号文の初回同期を完了しました。'))
    } catch (error) {
      // Either way the server's wrap is not this vault's key, and setup stopped before saving anything.
      setMessage(error instanceof LegacySyncWrapMismatch ? error
        : error instanceof UnverifiedRecipientProof ? new LegacySyncWrapMismatch()
        : failureText(error, t('同期サーバーへ接続できませんでした。')))
    }
    finally { setBusy(false) }
  }
  const syncNow = async () => {
    if (!onSyncNow) return
    setBusy(true); setMessage(''); setSuccess(false)
    try { setMessage(await onSyncNow()); setSuccess(true) }
    catch (error) { setMessage(failureText(error, t('同期できませんでした。'))) }
    finally { setBusy(false) }
  }
  const confirmOwnerSigner = async () => {
    if (!ownerSignerFile) return
    setBusy(true); setMessage(''); setSuccess(false)
    try {
      await onConfirmOwnerSigner(JSON.parse(await ownerSignerFile.text()) as unknown, ownerSignerFingerprint)
      setOwnerSignerFingerprint('')
      setSuccess(true); setMessage(t('管理者署名鍵の確認が完了しました。'))
    } catch {
      setMessage(t('管理者署名鍵を確認できませんでした。同期設定と照合用ファイル、指紋を確かめてください。'))
    } finally { setBusy(false) }
  }

  const missingFields = [
    [baseUrl, t('同期URL')],
    [organizationName, t('会社名')],
    [ownerDisplayName, t('管理者の表示名')],
    [ownerEmail, t('管理者のメール')],
    [ownerDeviceName, t('この端末名')],
  ].filter(([value]) => !value.trim()).map(([, label]) => t(label))
  const createSetupReason = missingFields.length
    ? t('{fields}を入れてください。', { fields: new Intl.ListFormat(getLocale()).format(missingFields) })
    : ''
  return <div className="modal-backdrop"><section className="modal sync-dialog bootstrap-dialog" role="dialog" aria-modal="true" aria-label={t('クラウド同期を設定')}>
    <div className="modal-header"><h2>{t('クラウド同期を設定')}</h2><button type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    <div className="kind-switch sync-mode-switch"><button type="button" className={panel === 'bootstrap' ? 'active' : ''} onClick={() => setPanel('bootstrap')}><ServerCog size={18} />{t('初めてサーバーを作る')}</button><button type="button" className={panel === 'connect' ? 'active' : ''} onClick={() => setPanel('connect')}><CloudCog size={18} />{t('設定済みのサーバーに接続')}</button></div>
    {serverRolledBack && <div className="safety-callout danger-callout" role="alert"><div>
      <strong>{t('同期サーバーの中身が前より古くなっています')}</strong>
      <p>{t('古いデータへのすり替えを防ぐため、同期を止めています。この端末の内容は変わっていません。')}</p>
      {onAcceptRestored
        ? <><p>{t('サーバーを控えから戻した時だけ、受け入れてください。いちばん新しく同期した端末から先に行います。控えの後に止めた端末は、もう一度止めてください。')}</p>
          <button type="button" className="secondary" disabled={busy} onClick={onAcceptRestored}>{t('控えから戻したサーバーを受け入れる')}</button></>
        : <p>{t('管理者に知らせてください。管理者が受け入れると、同期が戻ります。')}</p>}
    </div></div>}
    {message instanceof LegacySyncWrapMismatch
      ? <div className="safety-callout danger-callout sync-key-notice" role="alert">
          <strong>{t('同期を止めました')}</strong>
          <p>{message.message}</p>
        </div>
      : message && <p className={success ? 'form-success' : 'form-error'} role={success ? 'status' : 'alert'}>{message}</p>}

    {panel === 'bootstrap' ? <>
      {!setupPackage ? <>
        <p className="dialog-lead">{t('サーバーに置くための設定ファイルを作ります。金庫パスフレーズや key ファイルは入りません。')}</p>
        <details className="bootstrap-safety">
          <summary>{t('詳しく')}</summary>
          <p>{t('設定ファイルには暗号化した会社管理鍵、新しい端末ID、端末トークンが入ります。項目の平文、復号済みの会社管理鍵、金庫のデータ暗号鍵は入りません。')}</p>
        </details>
        <div className="form-grid">
          <label className="span-2">{t('同期URL（必須）')}<input type="url" required value={baseUrl} onChange={(event) => setBaseUrl(event.target.value)} placeholder="https://vault.example.com/api" /></label>
          <label>{t('会社名（必須）')}<input required value={organizationName} placeholder={t('合同会社〇〇')} onChange={(event) => setOrganizationName(event.target.value)} /></label>
          <label>{t('管理者の表示名（必須）')}<input required value={ownerDisplayName} onChange={(event) => setOwnerDisplayName(event.target.value)} /></label>
          <label>{t('管理者のメール（必須）')}<input type="email" required value={ownerEmail} onChange={(event) => setOwnerEmail(event.target.value)} /></label>
          <label>{t('この端末名（必須）')}<input required value={ownerDeviceName} onChange={(event) => setOwnerDeviceName(event.target.value)} /></label>
        </div>
        <div className="modal-actions">
          <label className="secondary package-upload"><Upload size={16} />{t('前に作った設定ファイルを読み込む')}<input type="file" accept=".json,application/json" onChange={(event) => void importPackage(event.target.files?.[0])} /></label>
          <button type="button" className="primary" disabled={busy || Boolean(createSetupReason)} aria-describedby={createSetupReason ? 'sync-setup-reason' : undefined} onClick={() => void generate()}>
            <FileKey2 size={17} />{busy ? t('作成中…') : t('設定ファイルを作る')}
          </button>
        </div>
        {createSetupReason && <p id="sync-setup-reason" className="sync-setup-reason">{createSetupReason}</p>}
      </> : <>
        <div className="bootstrap-ready"><span className="success-icon"><Check size={27} /></span><div><h3>{t('設定ファイルの準備完了')}</h3><p>{t('端末トークンは安全のため画面には表示していません。')}</p></div></div>
        <dl className="bootstrap-summary"><div><dt>{t('同期先')}</dt><dd>{setupPackage.syncBaseUrl}</dd></div><div><dt>{t('組織ID')}</dt><dd><code>{setupPackage.bootstrap.organizationId}</code></dd></div><div><dt>{t('端末ID')}</dt><dd><code>{setupPackage.bootstrap.ownerDeviceId}</code></dd></div><div><dt>{t('会社管理鍵')}</dt><dd>{t('管理者二重鍵でラップ済み')}</dd></div><div><dt>{t('端末トークン')}</dt><dd>{t('256bit・非表示')}</dd></div></dl>
        <div className="package-actions"><button type="button" className="secondary" onClick={() => downloadInitialSetupPackage(setupPackage)}><Download size={17} />{t('JSONを保存')}</button><button type="button" className="secondary" onClick={() => void copyEnvironment()}>{copied ? <Check size={17} /> : <Copy size={17} />}{copied ? t('コピーしました') : t('サーバーの設定値をコピー')}</button>{failed && <small className="form-error" role="alert">{t('コピーできませんでした。')}</small>}</div>
        <div className="secret-warning"><strong>{t('このファイルには端末トークンが含まれます。')}</strong><span>{t('サーバーの初回起動に使います。接続情報を入れ替えたという表示が出た後は、このファイルは使えなくなるので削除できます。')}</span></div>
        <div className="modal-actions"><button type="button" className="secondary" onClick={() => { setSetupPackage(null); setMessage(''); setSuccess(false) }}>{t('作り直す')}</button><button type="button" className="primary" disabled={busy} onClick={() => void connect(setupPackage)}><CloudCog size={17} />{busy ? t('接続確認中…') : t('サーバーへ接続して同期')}</button></div>
      </>}
    </> : <>
      <p className="dialog-lead">{t('初回設定が済んだサーバーへ、この端末用の接続情報でつなぎます。接続情報は入力欄から消し、個人の金庫の鍵で暗号化してこの端末に保存します。')}</p>
      <div className="form-grid"><label className="span-2">{t('同期サーバーURL')}<input type="url" value={baseUrl} onChange={(event) => setBaseUrl(event.target.value)} placeholder="https://vault.example.com/api" /></label><label className="span-2">{t('端末の接続情報')}<input type="password" value={token} onChange={(event) => setToken(event.target.value)} autoComplete="off" /></label></div>
      <div className="modal-actions"><label className="secondary package-upload"><Upload size={16} />{t('前に作った設定ファイルを読み込む')}<input type="file" accept=".json,application/json" onChange={(event) => void importPackage(event.target.files?.[0])} /></label><button type="button" className="primary" disabled={busy || token.length < 43} onClick={() => void connect()}><CloudCog size={17} />{busy ? t('接続中…') : t('同期を始める')}</button></div>
      {onReadSigningCandidate && <section className="safety-callout">
        <button type="button" className="secondary" disabled={busy} onClick={() => void showFingerprint()}>{t('管理者端末の署名鍵の指紋を表示')}</button>
        {signingCandidate && <>
          <p>{t('設置担当と照合する指紋 ')}<code>{signingCandidate.fingerprint}</code></p>
          <button type="button" className="secondary" onClick={() => downloadOwnerSigningCandidate(signingCandidate.candidate)}><Download size={17} />{t('公開鍵の照合用ファイルを保存')}</button>
        </>}
      </section>}
      <fieldset className="sync-owner-signer" disabled={busy}>
        <legend>{t('金庫の鍵を更新するときに使う管理者の署名鍵')}</legend>
        <div className="form-grid">
          <label className="span-2">{t('管理者の公開鍵の照合用ファイル')}
            <input type="file" accept=".json,application/json" onChange={event => setOwnerSignerFile(event.target.files?.[0])} />
          </label>
          <label className="span-2">{t('管理者から確認した指紋')}
            <input value={ownerSignerFingerprint} aria-describedby="sync-signer-fingerprint-help"
              onChange={event => setOwnerSignerFingerprint(event.target.value)} autoComplete="off" />
          </label>
          <p className="span-2 local-note" id="sync-signer-fingerprint-help">{t('指紋は、照合用ファイルを受け取った方法とは別の方法で管理者に確認してください。')}</p>
        </div>
        <button type="button" className="secondary" disabled={!ownerSignerFile || !ownerSignerFingerprint.trim()}
          onClick={() => void confirmOwnerSigner()}>{t('指紋を照合して端末に保存')}</button>
      </fieldset>
    </>}

    <div className="sync-dialog-footer"><p className="local-note"><ShieldCheck size={15} />{t('サーバーへ送るのは、暗号化した内容と版の番号、接続を確認するための情報だけです。')}</p>{onSyncNow && <button type="button" className="text-button" disabled={busy} onClick={() => void syncNow()}><CloudCog size={15} />{t('今すぐ同期')}</button>}</div>
  </section></div>
}
