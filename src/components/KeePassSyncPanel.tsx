import { syncedFileName } from './keePassSyncedFileName'
import { failureText } from '../i18n/failureText'
import { ShieldCheck } from 'lucide-react'
import { useRef, useState } from 'react'
import { downloadVaultExport, exportVaultKdbx, verifyVaultExportCredential, type VaultExportAttachment } from '../features/export/vaultExport'
import { applyKeePassSync, type KeePassSyncApplyResult, type KeePassSyncPlan } from '../features/import/keepass-sync'
import { attachmentBytes } from '../features/vault/attachments'
import type { SpaceKind } from '../features/vault/types'
import { kdbxMetaForSpaces } from '../features/vault/spaceProfile'
import { readLocalAttachment, readLocalEntryHistoryLimit, readLocalSpaceProfile, type VaultSession } from '../storage/vaultPersistence'
import { t } from '../i18n/index.ts'

export function KeePassSyncPanel({ plan, canWriteShared, sourceFile, sourcePassphrase, sourceKeyFile, session, onSpaceChange, onSync, onReset, onClose }: {
  plan: KeePassSyncPlan
  canWriteShared: boolean
  sourceFile: File
  sourcePassphrase: string
  sourceKeyFile: File | null
  session?: VaultSession
  onSpaceChange: (space: SpaceKind) => void
  onSync: (result: KeePassSyncApplyResult, sourceName: string) => Promise<boolean>
  onReset: () => void
  onClose: () => void
}) {
  const [deleteOnApply, setDeleteOnApply] = useState<Set<string>>(new Set())
  const [writeBack, setWriteBack] = useState(false)
  const [vaultPassphrase, setVaultPassphrase] = useState('')
  const [vaultKeyFile, setVaultKeyFile] = useState<File | null>(null)
  const [applied, setApplied] = useState<KeePassSyncApplyResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const applying = useRef(false)

  const run = async () => {
    if (busy || applying.current) return
    const result = applyKeePassSync(plan, deleteOnApply)
    setBusy(true); setError(''); applying.current = true
    let output: ArrayBuffer | undefined
    let kdbxKeyBytes: Uint8Array | undefined
    try {
      if (writeBack) {
        if (!session || !vaultPassphrase || !vaultKeyFile) { setError(t('書き戻すには金庫パスフレーズと解錠に使う key ファイルを入力してください。')); return }
        let vaultKeyValue: unknown
        try { vaultKeyValue = JSON.parse(await vaultKeyFile.text()) as unknown }
        catch { setError(t('金庫の key ファイルを読み込めませんでした。')); return }
        await verifyVaultExportCredential(vaultPassphrase, vaultKeyValue, session.shared.envelope, session.identity.userId)
        if (sourceKeyFile) kdbxKeyBytes = new Uint8Array(await sourceKeyFile.arrayBuffer())
        const added = new Map(result.attachmentBlobs.map((blob) => [blob.id, blob]))
        const attachments: VaultExportAttachment[] = []
        const seen = new Set<string>()
        for (const entry of result.entries.filter((candidate) => candidate.space === plan.space)) {
          for (const attachment of entry.attachments ?? []) {
            const key = `${entry.space}:${attachment.sha256}`
            if (seen.has(key)) continue
            seen.add(key)
            const blob = added.get(attachment.sha256)
            const bytes = blob ? await attachmentBytes([blob], attachment) : await readLocalAttachment(entry.space, attachment, session)
            attachments.push({ space: entry.space, sha256: attachment.sha256, name: attachment.name, bytes })
          }
        }
        // Write the space's own history limit and KeePass Meta (DefaultUserName / DatabaseDescription), as the export does.
        const historyMaxItems = await readLocalEntryHistoryLimit(plan.space, session)
        const meta = kdbxMetaForSpaces({ [plan.space]: await readLocalSpaceProfile(plan.space, session) }, [plan.space])
        output = await exportVaultKdbx(result.entries, [plan.space], sourcePassphrase, attachments, undefined,
          { historyMaxItems, ...(kdbxKeyBytes ? { keyFile: kdbxKeyBytes } : {}) }, meta)
      }
      const saved = await onSync(result, sourceFile.name)
      if (!saved) { setError(t('保存できませんでした。金庫を開き直してから、もう一度同期してください。')); return }
      if (output) downloadVaultExport({ bytes: new Uint8Array(output), mediaType: 'application/x-keepass2' }, syncedFileName(sourceFile.name))
      setApplied(result); setVaultKeyFile(null)
    } catch (reason) { setError(failureText(reason, t('KeePass のファイルと同期できませんでした。'))) }
    finally { kdbxKeyBytes?.fill(0); setVaultPassphrase(''); applying.current = false; setBusy(false) }
  }

  if (applied) return <>
    <div className="import-toolbar"><span><strong>{t('同期結果')}</strong>{t(': 追加 {added} / 更新 {updated} / 選んで削除 {deleted}', { added: applied.added, updated: applied.updated, deleted: applied.deleted })}</span></div>
    <p className="file-caption">{t('採らなかった側の値は鍵ハブの項目履歴に残しました。{value}', { value: writeBack ? t('同期済みKDBXも設定されたダウンロード先へ保存しました。') : t('同期元KDBXには書き戻していません。') })}</p>
    {error && <p className="form-error" role="alert">{error}</p>}
    <div className="modal-actions"><button type="button" className="secondary" onClick={onReset}>{t('別のKeePassファイルを同期する')}</button><button type="button" className="primary" onClick={onClose}>{t('閉じる')}</button></div>
  </>

  return <>
    <div className="import-toolbar"><span><strong>{t('同期前の確認')}</strong>{t(': 足す {add}件 / 更新 {value}件（KeePassが新しい {updateFromKeePass}件・鍵ハブが新しい {updateFromVault}件） / 相手で削除された {deletedOnKeePass}件', { add: plan.summary.add, value: plan.summary.updateFromKeePass + plan.summary.updateFromVault, updateFromKeePass: plan.summary.updateFromKeePass, updateFromVault: plan.summary.updateFromVault, deletedOnKeePass: plan.summary.deletedOnKeePass })}</span>
      <div>{t('合わせる金庫: ')}<select value={plan.space} onChange={(event) => { onSpaceChange(event.target.value as SpaceKind); setDeleteOnApply(new Set()) }} aria-label={t('同期する金庫')}><option value="personal">{t('個人')}</option>{canWriteShared && <option value="shared">{t('共有')}</option>}</select></div></div>
    <div className="safety-callout" role="status"><ShieldCheck size={20} /><p><strong>{t('まだ金庫には書いていません。')}</strong>{t('「合わせる」を押すまで項目も履歴も変わりません。採らなかった側は項目の履歴へ1版残します。')}</p></div>
    {plan.deletedOnKeePass.length > 0 && <fieldset className="sync-conflict-choices"><legend>{t('相手で削除された項目（選んだ物だけ鍵ハブでも削除）')}</legend>{plan.deletedOnKeePass.map((item) => <label key={item.entryId} className={deleteOnApply.has(item.entryId) ? 'selected' : ''}><input type="checkbox" checked={deleteOnApply.has(item.entryId)} onChange={(event) => setDeleteOnApply((held) => { const next = new Set(held); if (event.target.checked) next.add(item.entryId); else next.delete(item.entryId); return next })} /><span><strong>{item.title}</strong><small>{t('選ばなければ鍵ハブに残します')}</small></span></label>)}</fieldset>}
    <label className="checkbox"><input type="checkbox" checked={writeBack} onChange={(event) => setWriteBack(event.target.checked)} />{t('合わせた内容のKDBXも保存する（既定は保存しない）')}</label>
    {writeBack && <div className="form-grid">
      <label className="span-2">{t('金庫パスフレーズ')}<input type="password" autoComplete="current-password" value={vaultPassphrase} onChange={(event) => setVaultPassphrase(event.target.value)} aria-label={t('KDBX書き戻し前の金庫パスフレーズ')} /></label>
      <label className="span-2">{t('解錠に使う key ファイル')}<input type="file" accept=".kvkey,application/json" onChange={(event) => setVaultKeyFile(event.target.files?.[0] ?? null)} /></label>
      <p className="file-caption span-2">{t('同期元と同じKDBX用パスワードとキーファイルで、名前の末尾に「-synced」を付けたKDBXを保存します。KeePassのごみ箱の中身などは入らないため、元のファイルは消さずに残してください。')}</p>
    </div>}
    {error && <p className="form-error" role="alert">{error}</p>}
    <div className="modal-actions"><button type="button" className="secondary" onClick={onReset}>{t('選び直す')}</button><button type="button" className="primary" disabled={busy || (writeBack && (!vaultPassphrase || !vaultKeyFile))} onClick={() => void run()}>{busy ? t('合わせています…') : t('合わせる')}</button></div>
  </>
}
