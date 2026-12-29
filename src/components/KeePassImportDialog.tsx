import { failureText } from '../i18n/failureText'
import { AlertTriangle, CheckCircle2, FileUp, ShieldCheck, X } from 'lucide-react'
import { useRef, useState } from 'react'
import { applyKeePassImport, keePassHistoryLimitNote, parseKeePassFile, planKeePassImport, verifyKeePassImport, type ConflictChoice, type KeePassApplyResult, type KeePassDocument, type KeePassPlan, type KeePassVerifyResult } from '../features/import/keepass'
import { applyNotesCandidates, mergeKeePassDocuments, verifyMerge, type MergeResult, type MergeVerifyResult } from '../features/import/keepass-merge'
import { compareKeePassWithVault, missingOnlyDocument } from '../features/import/keepass-compare'
import { planKeePassSync, type KeePassSyncApplyResult, type KeePassSyncPlan } from '../features/import/keepass-sync'
import type { AttachmentBlob } from '../features/vault/attachments'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import type { VaultSession } from '../storage/vaultPersistence'
import { KeePassComparePanel } from './KeePassComparePanel'
import { KeePassSyncPanel } from './KeePassSyncPanel'
import { t } from '../i18n/index.ts'

interface Props {
  existing: VaultEntry[]
  /** Owner or manager: may choose the shared space. Others import into their personal space only. */
  canWriteShared: boolean
  /** Receives all entries after import and the attachment contents to import (KDBX), and saves them
 *  encrypted on the device. */
  /** `profile` is the file's Meta DefaultUserName / DatabaseDescription; the caller fills only the space's empty fields. */
  onImport: (entries: VaultEntry[], summary: string, attachmentBlobs: AttachmentBlob[], space: SpaceKind, profile?: { defaultUserName?: string; description?: string }) => Promise<boolean>
  /** Writes the already-previewed sync result to the encrypted local vault. */
  onSync?: (result: KeePassSyncApplyResult, sourceName: string) => Promise<boolean>
  session?: VaultSession
  /** Bytes of file content each space can still take (absent = the whole space limit). */
  attachmentRoom?: Partial<Record<SpaceKind, number>>
  onClose: () => void
}

const MASK = '••••••••'

/** The preview shows only the host: a KeePass URL can carry an ID and a password before its at-sign. */
function previewHost(url: string): string {
  if (!url) return ''
  try { return new URL(url).hostname } catch { return '' }
}

export function KeePassImportDialog({ existing, canWriteShared, onImport, onSync, session, attachmentRoom, onClose }: Props) {
  const [syncMode, setSyncMode] = useState(false)
  /** Read-only comparison with the whole vault; nothing is saved while this is on. */
  const [compareMode, setCompareMode] = useState(false)
  const [file, setFile] = useState<File | null>(null)
  /** Merge mode for several files: all selected files and the merged result. */
  const [files, setFiles] = useState<File[]>([])
  const [merge, setMerge] = useState<MergeResult | null>(null)
  const [approvedNotes, setApprovedNotes] = useState<Set<string>>(new Set())
  const [mergeVerify, setMergeVerify] = useState<MergeVerifyResult | null>(null)
  const [document, setDocument] = useState<KeePassDocument | null>(null)
  const [pendingKdbxFile, setPendingKdbxFile] = useState<File | null>(null)
  const [kdbxPassword, setKdbxPassword] = useState('')
  const [kdbxKeyFile, setKdbxKeyFile] = useState<File | null>(null)
  const [syncPlan, setSyncPlan] = useState<KeePassSyncPlan | null>(null)
  const [error, setError] = useState('')
  // The default is the safe side, personal only. Start in personal even if the current location is shared.
  // An import brings in hundreds of items at once, and undoing a mistake into shared means editing them one
  // by one. To import into shared, choose it explicitly in "Save to" below.
  const [space, setSpace] = useState<SpaceKind>('personal')
  const [includeRecycleBin, setIncludeRecycleBin] = useState(false)
  const [conflict, setConflict] = useState<ConflictChoice>('skip')
  const [confirmed, setConfirmed] = useState(false)
  const [applied, setApplied] = useState<KeePassApplyResult | null>(null)
  const [verify, setVerify] = useState<KeePassVerifyResult | null>(null)
  const [busy, setBusy] = useState(false)
  // Two clicks can land before React re-renders with busy=true; the ref closes that gap so one press saves once.
  const importing = useRef(false)

  const readSources = async (picked: File[]) => Promise.all(picked.map(async (item) => ({ name: item.name.replace(/\.(xml|csv)$/i, ''), document: parseKeePassFile(item.name, await item.text()) })))
  const load = async (list?: FileList | null) => {
    const picked = Array.from(list ?? [])
    if (picked.length === 0) return
    if ((syncMode || compareMode) && (picked.length !== 1 || !/\.kdbx$/i.test(picked[0].name))) {
      setError(syncMode ? t('同期する暗号化KDBXを1件選んでください。') : t('見比べる KeePass のファイル（.kdbx）を1件選んでください。')); return
    }
    setError(''); setApplied(null); setVerify(null); setMergeVerify(null); setMerge(null); setApprovedNotes(new Set())
    if (picked.some((item) => /\.kdbx$/i.test(item.name))) {
      if (picked.length !== 1) { setError(t('暗号化されたKeePassデータベースは1件ずつ選んでください。取り込み後に別のファイルを続けて追加できます。')); return }
      setPendingKdbxFile(picked[0]); setKdbxPassword(''); setKdbxKeyFile(null); setFile(null); setFiles([]); setDocument(null)
      return
    }
    try {
      if (picked.length === 1) {
        const sourceName = picked[0].name.split(/[\\/]/).pop()
        setDocument({ ...parseKeePassFile(picked[0].name, await picked[0].text()), ...(sourceName ? { sourceName } : {}) })
        setFile(picked[0]); setFiles([]); setPendingKdbxFile(null); return
      }
      // Merging several files: match by UUID and take the newer modification time (recycle bin handling follows
// includeRecycleBin)
      const result = mergeKeePassDocuments(await readSources(picked), { includeRecycleBin })
      setMerge(result); setDocument(result.document); setFiles(picked); setFile(null)
    } catch (reason) { setDocument(null); setFile(null); setFiles([]); setError(failureText(reason, t('KeePass ファイルを読み込めませんでした。'))) }
  }
  const unlockKdbx = async () => {
    if (!pendingKdbxFile) return
    setBusy(true); setError('')
    let keyFileBytes: Uint8Array | undefined
    try {
      const { parseKeePassKdbx } = await import('../features/import/keepass-kdbx')
      if (kdbxKeyFile) keyFileBytes = new Uint8Array(await kdbxKeyFile.arrayBuffer())
      const imported = await parseKeePassKdbx(await pendingKdbxFile.arrayBuffer(), kdbxPassword, {
        ...(keyFileBytes ? { keyFile: keyFileBytes } : {}), sourceName: pendingKdbxFile.name,
      })
      if (syncMode) {
        const prepared = planKeePassSync(imported, existing, { space, attachmentRoomBytes: attachmentRoom?.[space] })
        setSyncPlan(prepared)
      }
      setDocument(imported); setFile(pendingKdbxFile); setPendingKdbxFile(null)
      if (!syncMode) { setKdbxPassword(''); setKdbxKeyFile(null) }
    } catch (reason) { setError(failureText(reason, t('KeePassデータベースを開けませんでした。'))) }
    finally { keyFileBytes?.fill(0); setBusy(false) }
  }
  const toggleRecycleBin = async (checked: boolean) => {
    setIncludeRecycleBin(checked)
    if (files.length < 2) return
    try { const result = mergeKeePassDocuments(await readSources(files), { includeRecycleBin: checked }); setMerge(result); setDocument(result.document); setApprovedNotes(new Set()) }
    catch (reason) { setError(failureText(reason, t('統合をやり直せませんでした。'))) }
  }
  const toggleNote = (id: string, checked: boolean) => setApprovedNotes((held) => { const next = new Set(held); if (checked) next.add(id); else next.delete(id); return next })
  const comparison = compareMode && document ? compareKeePassWithVault(document, existing) : null
  // Only the missing items go on to the normal preview; a same-named item of another account is kept beside them.
  const importMissing = () => {
    if (!document || !comparison) return
    setDocument(missingOnlyDocument(document, comparison)); setConflict('keep-both'); setCompareMode(false)
  }
  const plan: KeePassPlan | null = document && !applied && !compareMode ? planKeePassImport(document, existing, { space, includeRecycleBin, attachmentRoomBytes: attachmentRoom?.[space] }) : null
  const runImport = async () => {
    if (!plan || busy || importing.current) return
    let result = applyKeePassImport(plan, existing, { space, includeRecycleBin, conflict, attachmentRoomBytes: attachmentRoom?.[space] })
    let notesAdded = 0
    if (merge && approvedNotes.size > 0) {
      // Add only the approved candidates found in notes, as `parent title / label` entries in the parent's group
      const byUuid = new Map(merge.document.entries.map((entry) => [entry.uuid, entry]))
      const extra = applyNotesCandidates(result.entries, merge.notesCandidates.filter((candidate) => approvedNotes.has(candidate.id)), byUuid, { space })
      result = { ...result, entries: extra.entries, added: result.added + extra.added }
      notesAdded = extra.added
    }
    importing.current = true
    setBusy(true)
    setError('')
    try {
      const saved = await onImport(result.entries, t('KeePass から {added}件を追加{value}、{overwritten}件を上書き、{skipped}件をスキップしました (グループ {groupsCreated}件を作成{value2})', { added: result.added, value: notesAdded > 0 ? t(' (うち備考由来 {notesAdded}件)', { notesAdded }) : '', overwritten: result.overwritten, skipped: result.skipped, groupsCreated: result.groupsCreated, value2: plan.stats.attachmentsImported > 0 ? t('・添付 {attachmentsImported}件', { attachmentsImported: plan.stats.attachmentsImported }) : '' }), result.attachmentBlobs, space,
        plan.document.defaultUserName || plan.document.description ? { defaultUserName: plan.document.defaultUserName, description: plan.document.description } : undefined)
      if (saved) setApplied(result)
      else setError(t('保存できませんでした。金庫が別の画面で更新された場合は、開き直してからもう一度取り込んでください。'))
    } finally { importing.current = false; setBusy(false) }
  }
  const runVerify = async () => {
    if (!file && files.length < 2) return
    setBusy(true); setError('')
    try {
      if (files.length > 1 && merge) {
        // Merge mode: re-read each XML; verify every UUID is in the merged result with matching SHA-256 of the
// chosen fields, and that the merged result is in KagiHub
        const sources = await readSources(files)
        setMergeVerify(await verifyMerge(sources, merge, { includeRecycleBin }))
        setVerify(await verifyKeePassImport(merge.document, existing, { space, includeRecycleBin, conflict }))
      } else if (file && /\.kdbx$/i.test(file.name) && document) {
        setVerify(await verifyKeePassImport(document, existing, { space, includeRecycleBin, conflict }))
      } else if (file) {
        // Re-read the source file and compare it on the device with what was saved in KagiHub
        const reread = parseKeePassFile(file.name, await file.text())
        setVerify(await verifyKeePassImport({ ...reread, sourceName: file.name.split(/[\\/]/).pop() }, existing, { space, includeRecycleBin, conflict }))
      }
    } catch (reason) { setError(failureText(reason, t('検証に失敗しました。'))) }
    finally { setBusy(false) }
  }
  const reset = () => { setFile(null); setFiles([]); setMerge(null); setMergeVerify(null); setApprovedNotes(new Set()); setDocument(null); setPendingKdbxFile(null); setKdbxPassword(''); setKdbxKeyFile(null); setApplied(null); setVerify(null); setConfirmed(false); setSyncPlan(null); setError('') }

  return <div className="modal-backdrop"><section className="modal import-dialog" role="dialog" aria-modal="true" aria-label={t('KeePass から取り込む')}>
    <div className="modal-header"><div><span className="eyebrow">{t('端末内だけで処理')}</span><h2>{t('KeePass から取り込む')}</h2></div><button type="button" className="icon-button" disabled={busy} onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    <div className="safety-callout"><ShieldCheck size={20} /><p><strong>{t('ファイルはサーバーへ送信しません。')}</strong>{t(' KeePass 2.x XML、KeePass 1.x／KeePassXC CSVと暗号化されたKDBXを端末内だけで解析します。マスターパスワードとキーファイルは画面に表示・保存しません。')}</p></div>
    {!document ? pendingKdbxFile ? <>
      <p className="file-caption">{t('選択: {name} — データベースは端末内のメモリ上で開きます。', { name: pendingKdbxFile.name })}</p>
      <label className="field">{t('マスターパスワード')}<input type="password" autoComplete="current-password" value={kdbxPassword} onChange={(event) => setKdbxPassword(event.target.value)} /></label>
      <label className="field">{t('キーファイル (使っている場合)')}<input type="file" accept=".key,.bin,application/octet-stream" onChange={(event) => setKdbxKeyFile(event.target.files?.[0] ?? null)} /></label>
      {error && <p className="form-error" role="alert">{error}</p>}
      <div className="modal-actions"><button type="button" className="secondary" onClick={reset}>{t('選び直す')}</button><button type="button" className="primary" disabled={busy || (!kdbxPassword && !kdbxKeyFile)} onClick={() => void unlockKdbx()}>{busy ? t('開いています…') : t('開いて内容を確認')}</button></div>
    </> : syncMode ? <>
      <div className="import-toolbar"><button type="button" className="secondary" onClick={() => { setSyncMode(false); setError('') }}>{t('通常の取り込みへ戻る')}</button></div>
      <label className="csv-drop"><FileUp size={30} /><strong>{t('同期する KDBX を選ぶ')}</strong><span>{t('項目UUIDと更新時刻を比べ、合わせる前に追加・更新・相手で削除された件数を示します。')}</span><input type="file" accept=".kdbx,application/octet-stream" onChange={(event) => void load(event.target.files)} /></label>
      {error && <p className="form-error" role="alert">{error}</p>}
    </> : compareMode ? <>
      <div className="import-toolbar"><button type="button" className="secondary" onClick={() => { setCompareMode(false); setError('') }}>{t('通常の取り込みへ戻る')}</button></div>
      <label className="csv-drop"><FileUp size={30} /><strong>{t('見比べる KeePass のファイル（.kdbx）を選ぶ')}</strong><span>{t('鍵ハブに無い物・パスワードが違う物・足りない中身を示します。金庫には何も書きません。')}</span><input type="file" accept=".kdbx,application/octet-stream" onChange={(event) => void load(event.target.files)} /></label>
      {error && <p className="form-error" role="alert">{error}</p>}
    </> : <>
      <div className="import-toolbar"><button type="button" className="secondary" onClick={() => { setCompareMode(true); setError('') }}>{t('KeePass と見比べる（保存しない）')}</button><button type="button" className="secondary" disabled={!onSync} onClick={() => { setSyncMode(true); setError('') }}>{t('KeePass のファイルと同期')}</button></div>
      <label className="csv-drop"><FileUp size={30} /><strong>{t('KeePass のファイルを選ぶ')}</strong><span>{t('KeePass XML／CSVは複数選択して統合できます。KDBXは1件ずつ開き、取り込み後に別のKDBXも続けて追加できます。')}</span><input type="file" multiple accept=".kdbx,.xml,.csv,application/octet-stream,text/xml,application/xml,text/csv" onChange={(event) => void load(event.target.files)} /></label>
      {error && <p className="form-error" role="alert">{error}</p>}
      <details className="export-help"><summary>{t('KeePass 2 から書き出す方法')}</summary><ol><li>{t('KeePass 2 でデータベースを開き、「ファイル → エクスポート」を選びます。')}</li><li>{t('形式「KeePass XML (2.x)」を選び、XML を保存します (平文です)。')}</li><li>{t('ここで XML を選んで取り込み、「検証」で一致を確認した後、XML を自分で削除してください。')}</li></ol></details>
    </> : comparison ? <KeePassComparePanel result={comparison} onImportMissing={importMissing} onReset={reset} onClose={onClose} />
    : syncPlan && file && onSync ? <KeePassSyncPanel plan={syncPlan} canWriteShared={canWriteShared} sourceFile={file}
      sourcePassphrase={kdbxPassword} sourceKeyFile={kdbxKeyFile} session={session}
      onSpaceChange={(next) => { setSpace(next); setSyncPlan(document ? planKeePassSync(document, existing, { space: next, attachmentRoomBytes: attachmentRoom?.[next] }) : null) }}
      onSync={onSync} onReset={reset} onClose={onClose} /> : plan && busy ? <p role="status">{t('端末内の金庫に保存しています…')}</p> : plan ? <>
      <div className="import-toolbar">
        <span><strong>{merge ? t('統合 ({value})', { value: files.map((item) => item.name).join(' + ') }) : plan.document.databaseName || file?.name}</strong>{t(': グループ {groups} / エントリ {entries} / TOTP {totp}{value} / 添付 {attachmentsImported}{value2} / 重複 {duplicates} / 既存と衝突 {conflicts}{value3}{value4}{value5}{value6}', { groups: plan.stats.groups, entries: plan.stats.entries, totp: plan.stats.totp, value: plan.stats.totpErrors > 0 ? t(' (解釈不可 {totpErrors})', { totpErrors: plan.stats.totpErrors }) : '', attachmentsImported: plan.stats.attachmentsImported, value2: plan.stats.attachmentsSkipped > 0 ? t(' (取り込まない {attachmentsSkipped})', { attachmentsSkipped: plan.stats.attachmentsSkipped }) : '', duplicates: plan.stats.duplicates, conflicts: plan.stats.conflicts, value3: plan.stats.historyEntries > 0 ? t(' / 履歴 {historyEntries}件 (最新のみ)', { historyEntries: plan.stats.historyEntries }) : '', value4: plan.stats.recycleBinEntries > 0 ? t(' / ごみ箱 {recycleBinEntries}', { recycleBinEntries: plan.stats.recycleBinEntries }) : '', value5: plan.stats.missingReferences > 0 ? t(' / 参照先が無い欄 {missingReferences}件', { missingReferences: plan.stats.missingReferences }) : '', value6: keePassHistoryLimitNote(plan.document) })}</span>
        <div>{t('保存先: ')}<select value={space} onChange={(event) => setSpace(event.target.value as SpaceKind)} aria-label={t('保存先')}><option value="personal">{t('個人')}</option>{canWriteShared && <option value="shared">{t('共有')}</option>}</select></div>
      </div>
      <div className="import-toolbar">
        <label className="checkbox"><input type="checkbox" checked={includeRecycleBin} onChange={(event) => void toggleRecycleBin(event.target.checked)} />{t('ごみ箱 (RecycleBin) も取り込む')}</label>
        <div>{t('既存と衝突したとき: ')}<select value={conflict} onChange={(event) => setConflict(event.target.value as ConflictChoice)} aria-label={t('衝突時の扱い')}><option value="skip">{t('スキップ')}</option><option value="overwrite">{t('上書き')}</option><option value="keep-both">{t('両方残す')}</option></select></div>
      </div>
      {merge && <div className="safety-callout" role="status"><ShieldCheck size={20} /><p><strong>{t('統合プレビュー')}</strong>{t(': 採用 {adopted} / 同一 {identical} / 更新採用 {updated} / 追加 {added} / 統合候補 {unifyCandidates} / 備考由来候補 {notesCandidates}{value}', { adopted: merge.summary.adopted, identical: merge.summary.identical, updated: merge.summary.updated, added: merge.summary.added, unifyCandidates: merge.summary.unifyCandidates, notesCandidates: merge.summary.notesCandidates, value: merge.summary.excludedRecycleBin > 0 ? t(' / ごみ箱除外 {excludedRecycleBin}', { excludedRecycleBin: merge.summary.excludedRecycleBin }) : '' })}<br /><small>{t('採用の出典: {value}。負けた側の値は説明欄に「差分フィールド名のみ」で注記し、備考は新→旧の順で両方残します。', { value: Object.entries(merge.summary.bySource).map(([name, count]) => `${name} ${count}`).join(' / ') })}</small></p></div>}
      {merge && merge.unifyCandidates.length > 0 && <details className="export-help"><summary>{t('統合候補 {count}件 (同名サービスが別階層に散っています — 自動では動かしません)', { count: merge.unifyCandidates.length })}</summary><ul>{merge.unifyCandidates.map((candidate) => <li key={`${candidate.reason}:${candidate.key}`}>[{candidate.reason === 'title' ? t('名前') : t('サイト')}] {candidate.members.map((member) => member.fullPath).join(' ⇔ ')}</li>)}</ul></details>}
      {merge && merge.notesCandidates.length > 0 && <details className="export-help"><summary>{t('備考由来候補 {count}件 (承認 {count2}) — 備考内の「ラベル: 値」を「親タイトル / ラベル」エントリへ分離します。元の備考は変えません', { count: merge.notesCandidates.length, count2: approvedNotes.size })}</summary>
        <div className="import-toolbar"><button type="button" className="secondary" onClick={() => setApprovedNotes(new Set(merge.notesCandidates.map((candidate) => candidate.id)))}>{t('すべて承認')}</button><button type="button" className="secondary" onClick={() => setApprovedNotes(new Set())}>{t('すべて外す')}</button></div>
        <ul>{merge.notesCandidates.map((candidate) => <li key={candidate.id}><label className="checkbox"><input type="checkbox" checked={approvedNotes.has(candidate.id)} onChange={(event) => toggleNote(candidate.id, event.target.checked)} /><strong>{candidate.title}</strong> <small>{t('({parentPath}) 値: {value}', { parentPath: candidate.parentPath, value: candidate.sensitive ? MASK : candidate.value })}</small></label></li>)}</ul></details>}
      {plan.stats.attachmentNames.length > 0 && <details className="export-help"><summary>{t('取り込まない添付ファイル {count}件（1 ファイル 4 MB・金庫ごとに 4 MB まで。XML・CSV は名前だけ）', { count: plan.stats.attachmentNames.length })}</summary><ul>{plan.stats.attachmentNames.map((name) => <li key={name}>{name}</li>)}</ul></details>}
      <div className="import-table-wrap"><table><thead><tr><th>{t('完全パス')}</th><th>{t('ログインID')}</th><th>{t('パスワード')}</th><th>{t('確認')}</th></tr></thead><tbody>{plan.rows.map((row) => <tr key={row.entry.uuid} style={row.excluded ? { opacity: 0.45 } : undefined}><td><strong>{row.fullPath}</strong><small>{previewHost(row.entry.url)}{row.entry.otp ? ' · TOTP' : ''}{row.entry.custom.length > 0 ? t(' · 追加項目 {count}', { count: row.entry.custom.length }) : ''}</small></td><td>{row.entry.username || t('未設定')}</td><td>{row.entry.password ? MASK : t('空')}</td><td>{row.excluded ? <span>{t('ごみ箱 (除外)')}</span> : row.conflictWith ? <span className="duplicate"><AlertTriangle size={14} />{t('既存と衝突')}</span> : row.duplicateInSource ? <span className="duplicate"><AlertTriangle size={14} />{t('重複')}</span> : <span className="new-row"><CheckCircle2 size={14} />{t('新規')}</span>}</td></tr>)}</tbody></table></div>
      {error && <p className="form-error" role="alert">{error}</p>}
      {plan.document.format === 'kdbx' ? <p className="file-caption">{t('元の暗号化データベースはそのまま保管してください。')}</p> : <label className="checkbox deletion-check"><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />{t('取込と検証の後に、平文の書き出しファイルを自分で削除します')}</label>}
      <div className="modal-actions"><button type="button" className="secondary" onClick={reset}>{t('選び直す')}</button><button type="button" className="primary" disabled={(plan.document.format !== 'kdbx' && !confirmed) || plan.stats.entries === 0} onClick={runImport}>{t('確認して取り込む')}</button></div>
    </> : applied && <>
      <div className="import-toolbar"><span><strong>{t('取込完了')}</strong>{t(': 追加 {added} / 上書き {overwritten} / スキップ {skipped} / 作成グループ {groupsCreated}', { added: applied.added, overwritten: applied.overwritten, skipped: applied.skipped, groupsCreated: applied.groupsCreated })}</span></div>
      {mergeVerify && <div className={mergeVerify.ok ? 'safety-callout' : 'form-error'} role="status">{mergeVerify.ok ? <CheckCircle2 size={20} /> : <AlertTriangle size={20} />}<p><strong>{mergeVerify.ok ? t('統合検証一致') : t('統合検証で不一致があります')}</strong>{t(': 各ファイルの UUID {foundUuids}/{expectedUuids}、採用フィールド SHA-256 照合 {fieldsChecked}件、備考保持 {notesChecked}件', { foundUuids: mergeVerify.foundUuids, expectedUuids: mergeVerify.expectedUuids, fieldsChecked: mergeVerify.fieldsChecked, notesChecked: mergeVerify.notesChecked })}{mergeVerify.mismatches.length > 0 && <ul>{mergeVerify.mismatches.map((item, index) => <li key={index}>{item.fullPath} — {item.field}: {item.reason}</li>)}</ul>}</p></div>}
      {verify ? <div className={verify.ok ? 'safety-callout' : 'form-error'} role="status">
        {verify.ok ? <CheckCircle2 size={20} /> : <AlertTriangle size={20} />}
        <p><strong>{verify.ok ? t('検証一致') : t('検証で不一致があります')}</strong>{t(': エントリ {foundEntries}/{expectedEntries}、グループ {foundGroups}/{expectedGroups}、フィールド SHA-256 照合 {fieldsChecked}件', { foundEntries: verify.foundEntries, expectedEntries: verify.expectedEntries, foundGroups: verify.foundGroups, expectedGroups: verify.expectedGroups, fieldsChecked: verify.fieldsChecked })}{verify.mismatches.length > 0 && <ul>{verify.mismatches.map((item, index) => <li key={index}>{item.fullPath} — {item.field}: {item.reason}</li>)}</ul>}</p>
      </div> : <p className="file-caption">{t('{value} 件数と各フィールドの SHA-256 一致を端末内で確認します。', { value: document?.format === 'kdbx' ? t('「検証」で解錠時に読み込んだ内容と照合します。') : t('「検証」で元ファイルを再読込して照合します。') })}</p>}
      {error && <p className="form-error" role="alert">{error}</p>}
      <div className="modal-actions"><button type="button" className="secondary" onClick={() => void runVerify()} disabled={busy}>{busy ? t('検証中…') : t('検証')}</button><button type="button" className="secondary" onClick={reset}>{t('別のKeePassファイルを続けて取り込む')}</button><button type="button" className="primary" onClick={onClose}>{t('閉じる')}</button></div>
    </>}
  </section></div>
}
