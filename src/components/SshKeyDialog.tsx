import { SSH_CAN_SIGN, SSH_CANNOT_SIGN } from '../features/vault/itemKinds'
import { failureText } from '../i18n/failureText'
import { Download, KeyRound, Upload, X } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import { VaultExportAuthenticationError } from '../features/export/vaultExport'
import { generateEd25519OpenSshKey, importOpenSshPrivateKey, type SshKeyMaterial } from '../features/ssh/opensshKey'
import { createVerifiedSshKeyExport, isSigningKeyType } from '../features/ssh/sshKeyExport'
import { itemFieldValue } from '../features/vault/itemKinds'
import type { EntryDraft, SpaceKind, VaultEntry } from '../features/vault/types'
import type { VaultSession } from '../storage/vaultPersistence'
import { t } from '../i18n/index.ts'

function draftFor(material: SshKeyMaterial, title: string, space: SpaceKind): EntryDraft {
  return { kind: 'ssh-key', title: title.trim() || material.comment || t('SSH の鍵'), url: '', username: '', password: '', parentId: null,
    description: '', environment: 'other', ownerLabel: '', tags: '', favorite: false, space, itemValues: {
      'ssh-private-key': material.privateKey,
      'ssh-public-key': material.publicKey,
      'ssh-fingerprint': material.fingerprint,
      'ssh-key-type': material.keyType,
      'ssh-signing-capability': material.canSign ? SSH_CAN_SIGN : SSH_CANNOT_SIGN,
    } }
}

function downloadText(text: string, filename: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/x-pem-file' }))
  const anchor = document.createElement('a')
  anchor.href = url; anchor.download = filename; anchor.click()
  setTimeout(() => URL.revokeObjectURL(url), 0)
}

export function SshKeyDialog({ entries, session, defaultSpace, onSave, onClose }: {
  entries: VaultEntry[]
  session?: VaultSession
  defaultSpace: SpaceKind
  onSave: (draft: EntryDraft) => Promise<void>
  onClose: () => void
}) {
  const sshKeys = useMemo(() => entries.filter(entry => entry.kind === 'ssh-key'), [entries])
  const [title, setTitle] = useState('')
  const [space, setSpace] = useState(defaultSpace)
  const [privateText, setPrivateText] = useState('')
  const [keyPassphrase, setKeyPassphrase] = useState('')
  const [selectedId, setSelectedId] = useState(sshKeys[0]?.id ?? '')
  const [vaultPassphrase, setVaultPassphrase] = useState('')
  const [keyFile, setKeyFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const fileInput = useRef<HTMLInputElement>(null)

  const saveMaterial = async (material: SshKeyMaterial) => {
    await onSave(draftFor(material, title, space))
    setPrivateText(''); setKeyPassphrase(''); setMessage(t('SSH の鍵を金庫へ保存しました。'))
  }
  const run = async (operation: () => Promise<void>) => {
    if (busy) return
    setBusy(true); setError(''); setMessage('')
    try { await operation() } catch (reason) { setError(failureText(reason, t('SSH の鍵を扱えませんでした。'))) }
    finally { setBusy(false) }
  }
  const selected = sshKeys.find(entry => entry.id === selectedId)
  const exportSelected = async () => {
    if (!selected || !session || !vaultPassphrase) throw new Error(t('書き出す鍵と金庫パスフレーズを入れてください。'))
    let parsedKeyFile: unknown = null
    if (keyFile) parsedKeyFile = JSON.parse(await keyFile.text()) as unknown
    let text: string
    try { text = await createVerifiedSshKeyExport({ entry: selected, passphrase: vaultPassphrase, keyFile: parsedKeyFile, envelope: session[selected.space].envelope, userId: session.identity.userId }) }
    catch (reason) { if (reason instanceof VaultExportAuthenticationError) throw new Error(t('金庫パスフレーズまたは key ファイルが違います。')); throw reason }
    downloadText(text, `${selected.title.replace(/[<>:"/\\|?*]/g, '_') || 'id_ed25519'}`)
    setVaultPassphrase(''); setMessage(isSigningKeyType(itemFieldValue(selected, 'ssh-key-type'))
      ? t('パスフレーズ無しの OpenSSH 秘密鍵を書き出しました。')
      : t('秘密鍵を取り込んだ時のまま書き出しました。取り込んだ時にパスフレーズが付いていた鍵は、使う時もそのパスフレーズが要ります。'))
  }

  return <div className="modal-backdrop" role="presentation"><section className="modal export-dialog" role="dialog" aria-modal="true" aria-labelledby="ssh-key-title">
    <div className="modal-header"><h2 id="ssh-key-title">{t('SSH の鍵')}</h2><button type="button" className="icon-button" onClick={onClose} aria-label={t('SSH の鍵の画面を閉じる')}><X /></button></div>
    <p>{t('Ed25519 は作成・署名できます。RSA と ECDSA は保管と書き出しだけで、署名には使えません。')}</p>
    <div className="form-grid">
      <label>{t('項目名')}<input value={title} onChange={event => setTitle(event.target.value)} /></label>
      <label>{t('保存先')}<select value={space} onChange={event => setSpace(event.target.value as SpaceKind)}><option value="personal">{t('個人')}</option><option value="shared">{t('共有')}</option></select></label>
      <button type="button" className="primary span-2" disabled={busy} aria-label={t('{value}を Ed25519 で作る', { value: title || t('SSH の鍵') })} onClick={() => void run(async () => saveMaterial(await generateEd25519OpenSshKey(title)))}><KeyRound size={17} />{t('Ed25519 の鍵を作る')}</button>
      <label className="span-2">{t('OpenSSH 秘密鍵')}<textarea rows={6} value={privateText} onChange={event => setPrivateText(event.target.value)} /></label>
      <label>{t('鍵のパスフレーズ')}<input type="password" value={keyPassphrase} onChange={event => setKeyPassphrase(event.target.value)} /></label>
      <label>{t('秘密鍵のファイル')}<input ref={fileInput} type="file" accept=".pem,.key,application/x-pem-file,text/plain" onChange={event => void run(async () => {
        const file = event.target.files?.[0]; if (!file) return
        setPrivateText(await file.text())
      })} /></label>
      <button type="button" className="secondary span-2" disabled={busy || !privateText} aria-label={t('{value}を取り込む', { value: title || t('SSH の鍵') })} onClick={() => void run(async () => saveMaterial(await importOpenSshPrivateKey(privateText, keyPassphrase)))}><Upload size={17} />{t('貼り付けた鍵を取り込む')}</button>
    </div>
    {sshKeys.length > 0 && <fieldset><legend>{t('秘密鍵を書き出す')}</legend><div className="form-grid">
      <label className="span-2">{t('SSH の鍵')}<select value={selectedId} onChange={event => setSelectedId(event.target.value)}>{sshKeys.map(entry => <option key={`${entry.space}:${entry.id}`} value={entry.id}>{t('{title}（{value}）', { title: entry.title, value: entry.space === 'personal' ? t('個人') : t('共有') })}</option>)}</select></label>
      <label>{t('金庫パスフレーズ')}<input type="password" autoComplete="current-password" value={vaultPassphrase} onChange={event => setVaultPassphrase(event.target.value)} /></label>
      <label>{t('解錠に使う key ファイル')}<input type="file" accept=".kvkey,application/json" onChange={event => setKeyFile(event.target.files?.[0] ?? null)} /></label>
      <button type="button" className="secondary span-2" disabled={busy || !selected} aria-label={t('{value}の秘密鍵を書き出す', { value: selected?.title ?? t('SSH の鍵') })} onClick={() => void run(exportSelected)}><Download size={17} />{t('再確認して書き出す')}</button>
    </div></fieldset>}
    {error && <p className="form-error" role="alert">{error}</p>}{message && <p className="form-success" role="status">{message}</p>}
    <div className="modal-actions"><button type="button" className="secondary" onClick={onClose}>{t('閉じる')}</button></div>
  </section></div>
}
