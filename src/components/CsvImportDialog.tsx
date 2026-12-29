import { failureText } from '../i18n/failureText'
import { FileCheck2, FileUp, ShieldCheck, X } from 'lucide-react'
import { useRef, useState } from 'react'
import { selectedImportRows, type ImportedBatch, type ImportedLogin } from '../features/import/csv'
import { importExportFile } from '../features/import/importFile'
import type { GoogleAuthenticatorImportChoice } from '../features/import/googleAuthenticatorMigration'
import { isItemKind, ITEM_KIND_SPECS, kindLabel } from '../features/vault/itemKinds'
import { suggestedEntryFolderIds } from '../features/vault/categories'
import { displayPath, type SpaceKind, type VaultEntry } from '../features/vault/types'
import { GoogleAuthenticatorImport } from './GoogleAuthenticatorImport'
import { t } from '../i18n'

interface Props {
  existing: VaultEntry[]
  canWriteShared: boolean
  onImport: (batch: ImportedBatch) => Promise<void>
  onImportAuthenticator: (choices: GoogleAuthenticatorImportChoice[]) => Promise<void>
  onClose: () => void
}

/** What the review table shows for a row: never a password, a card number, a code or an ID number. */
export function importPreview(row: ImportedLogin) {
  const itemSecrets = isItemKind(row.kind) ? ITEM_KIND_SPECS[row.kind].fields.filter(field => field.sensitive).map(field => row.itemValues?.[field.purpose] ?? '') : []
  const secrets = [row.username, row.password, ...itemSecrets, ...(row.extraFields ?? []).filter(field => field.sensitive).map(field => field.value)]
  const safe = (value: string) => secrets.some(secret => secret && value.includes(secret)) ? '' : value
  let host = ''
  try { host = safe(new URL(row.url).hostname) } catch { /* Only a parsed hostname belongs in the preview. */ }
  return { name: safe(row.name === row.url ? '' : row.name) || host || t('名称未設定'), host, kind: kindLabel(row.kind ?? 'login') }
}

export function CsvImportDialog({ existing, canWriteShared, onImport, onImportAuthenticator, onClose }: Props) {
  const [batch, setBatch] = useState<ImportedBatch | null>(null)
  const [error, setError] = useState('')
  const [editing, setEditing] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [keeperFile, setKeeperFile] = useState<File | null>(null)
  const [keeperCsvWithoutHeader, setKeeperCsvWithoutHeader] = useState(false)
  const keeperInput = useRef<HTMLInputElement>(null)
  const saving = useRef(false)
  const reviewedEntries = useRef(existing)
  const readNumber = useRef(0)
  const load = async (file?: File, withoutHeader = false) => {
    if (!file) return
    const request = ++readNumber.current
    setError('')
    try {
      const loaded = await importExportFile(file, existing, { keeperCsvWithoutHeader: withoutHeader })
      if (request !== readNumber.current) return
      reviewedEntries.current = existing
      setBatch(loaded)
    } catch (reason) {
      if (request === readNumber.current) setError(failureText(reason, t('書き出しファイルを読み込めませんでした。')))
    }
  }
  const chooseImportFile = (input: HTMLInputElement, keeper: boolean) => {
    const file = input.files?.[0]
    if (!file) return
    input.value = ''
    setKeeperFile(keeper ? file : null)
    setKeeperCsvWithoutHeader(false)
    if (keeper) {
      readNumber.current += 1
      setError('')
    } else {
      void load(file)
    }
  }
  const rows = batch?.rows ?? []
  const visibleRows = rows.filter(row => !row.internal)
  const selectedVisible = visibleRows.filter(row => row.included)
  const selected = selectedImportRows(rows)
  const update = (id: string, values: Partial<Pick<ImportedLogin, 'included' | 'parentId'>>) =>
    setBatch(current => current ? { ...current, rows: current.rows.map(row => row.id === id ? { ...row, ...values } : row) } : current)
  const changeSpace = (space: SpaceKind, id?: string) => {
    setBatch(current => {
      if (!current) return current
      if (!id) return { ...current, rows: current.rows.map(row => ({ ...row, space,
        parentId: row.internal || current.rows.some(parent => parent.internal && parent.id === row.parentId) ? row.parentId : null })) }
      return { ...current, rows: current.rows.map(row => row.id === id && row.space !== space ? { ...row, space, parentId: null } : row) }
    })
    setEditing(null)
  }
  const bySpace = { personal: existing.filter(entry => entry.space === 'personal'), shared: existing.filter(entry => entry.space === 'shared') }
  const submit = async () => {
    if (saving.current || !selected.length) return
    if (reviewedEntries.current !== existing) {
      setError(t('金庫が変更されました。ファイルを選び直して、重複と保存先を確認してください。'))
      return
    }
    saving.current = true
    setBusy(true)
    setError('')
    try { await onImport({ ...batch!, rows: selected }) }
    catch (reason) { setError(failureText(reason, t('保存できませんでした。金庫の状態を確認してから、ファイルを選び直してください。'))) }
    finally { saving.current = false; setBusy(false) }
  }
  return <div className="modal-backdrop"><section className="modal import-dialog" role="dialog" aria-modal="true" aria-labelledby="csv-import-title">
    <div className="modal-header"><div><span className="eyebrow">{t('端末内だけで処理')}</span><h2 id="csv-import-title">{t('他のアプリ・ブラウザから取り込む')}</h2></div><button type="button" className="icon-button" disabled={busy} onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    <div className="safety-callout"><ShieldCheck size={20} /><p>{t('ファイルは端末の中だけで読み、元のファイルは手元に残ります。')}</p></div>
    {error && <p className="form-error" role="alert">{error}</p>}
    {visibleRows.length === 0 ? <>
      <GoogleAuthenticatorImport existing={existing} canWriteShared={canWriteShared} onImport={onImportAuthenticator} />
      <label className="csv-drop"><FileUp size={30} /><strong>{t('CSV・CXF・1PUX・JSONファイルを選ぶ（ZIPも可）')}</strong><span>FIDO CXF / Chrome / Edge / Firefox / Apple / Bitwarden / 1Password / NordPass / Proton Pass / Dashlane / LastPass</span><input type="file" accept=".csv,.cxf,.1pux,.json,.zip,.pgp,text/csv,application/json,application/zip" onChange={event => chooseImportFile(event.currentTarget, false)} /></label>
      <div className="keeper-csv-chooser">
        <button type="button" className="secondary" onClick={() => keeperInput.current?.click()}><FileUp size={17} />{t('Keeper の CSV を選ぶ')}</button>
        <span>{t('Keeper の CSV は1行目の形が違うため、こちらから選んでください。')}</span>
        <input ref={keeperInput} type="file" accept=".csv,text/csv" hidden aria-label={t('Keeper の CSV ファイル')} onChange={event => chooseImportFile(event.currentTarget, true)} />
      </div>
      {keeperFile && <>
        <p className="keeper-csv-filename" aria-live="polite">{t('選んだファイル：{name}', { name: keeperFile.name })}</p>
        <label className="import-option keeper-csv-option">
          <input type="checkbox" checked={keeperCsvWithoutHeader} onChange={event => setKeeperCsvWithoutHeader(event.target.checked)} />
          {t('Keeper の CSV の1行目に見出しがない（Folder, Title などの行がない）')}
        </label>
        <div className="keeper-csv-chooser">
          <button type="button" className="secondary" onClick={() => void load(keeperFile, keeperCsvWithoutHeader)}><FileCheck2 size={17} />{t('Keeper の CSV の内容を確認')}</button>
        </div>
      </>}
      <details className="export-help"><summary>{t('各ブラウザから書き出す方法')}</summary><ol><li>{t('ブラウザのパスワード管理画面を開きます。')}</li><li>{t('「パスワードをエクスポート」からCSVを保存します。')}</li><li>{t('1Passwordは「1Password Unencrypted Export (.1pux)」を選ぶと、種類・欄・添付も取り込めます。')}</li><li>{t('Bitwardenは「.json」（暗号化なし）を選ぶと、種類・欄・フォルダーも取り込めます。')}</li><li>{t('Proton Passは暗号化しないZIPかCSVを選びます。暗号化した書き出し（PGP）は読めません。')}</li><li>{t('Dashlaneは書き出したZIPをそのまま選びます。読むのはログイン（credentials）のCSVだけです。')}</li><li>{t('KeeperはCSVかJSON、NordPassはCSVを選びます。')}</li><li>{t('LastPassは「エクスポート」で保存したCSVをそのまま選ぶと、フォルダー・お気に入り・セキュアメモも取り込めます。')}</li></ol></details>
    </> : <>
      <div className="import-toolbar"><span><strong>{t('{total}件のうち{selected}件を取り込みます', { total: visibleRows.length, selected: selectedVisible.length })}</strong>
        {batch!.skippedTrashed > 0 && t('・ごみ箱 {skippedTrashed}件は取り込みません', { skippedTrashed: batch!.skippedTrashed })}
        {batch!.attachmentsSkipped > 0 && t('・添付 {attachmentsSkipped}件は上限または欠損のため取り込みません', { attachmentsSkipped: batch!.attachmentsSkipped })}
        {(batch!.unsupportedCredentials ?? 0) > 0 && t('・未対応のCXF資格情報 {unsupportedCredentials}件は取り込みません', { unsupportedCredentials: batch!.unsupportedCredentials ?? 0 })}
        {(batch!.skippedItems ?? 0) > 0 && t('・未対応の種類の項目 {count}件は取り込みません', { count: batch!.skippedItems! })}
        {(batch!.skippedPasskeys ?? 0) > 0 && t('・パスキー {count}件は取り込みません', { count: batch!.skippedPasskeys! })}
        {batch!.skippedFiles?.length ? t('・{value} は形が公開されていないため取り込みません', { value: batch!.skippedFiles.join(t('、')) }) : ''}</span>
        {canWriteShared && <div>{t('領域を一括変更 ')}<button type="button" disabled={busy} onClick={() => changeSpace('personal')}>{t('個人')}</button><button type="button" disabled={busy} onClick={() => changeSpace('shared')}>{t('共有')}</button></div>}</div>
      <div className="import-table-wrap csv-review"><table><thead><tr><th>{t('サービス')}</th><th>{t('取り込みの確認')}</th><th>{t('保存先')}</th></tr></thead><tbody>{visibleRows.map((row, index) => {
        const { name, host, kind } = importPreview(row)
        const scope = bySpace[row.space]
        const folders = editing === row.id ? scope.filter(entry => entry.kind === 'group') : []
        const sourceFolder = rows.find(item => item.internal && item.id === row.parentId)
        const suggestions = editing === row.id ? suggestedEntryFolderIds(scope, row.space, row.name, row.url, row.tags ?? [t('ブラウザ取込')]) : new Set<string>()
        const option = (folder: VaultEntry) => <option key={folder.id} value={folder.id}>{displayPath(scope, folder.id)}</option>
        return <tr key={row.id}><td><strong>{name}</strong>{host && name !== host && <small>{host}</small>}{row.kind && <small>{kind}</small>}</td>
          <td>{row.duplicate && <small>{row.duplicate === 'vault' ? t('金庫に同じURLとIDがあります') : t('書き出し内に同じURLとIDがあります')}</small>}
            <label><input type="checkbox" disabled={busy} checked={row.included} onChange={event => update(row.id, { included: event.target.checked })} />{row.duplicate ? t('別項目として取り込む') : t('取り込む')}</label></td>
          <td>{row.included && <>
            {canWriteShared ? <select aria-label={t('{value}行目の領域', { value: index + 1 })} disabled={busy} value={row.space} onChange={event => changeSpace(event.target.value as SpaceKind, row.id)}><option value="personal">{t('個人')}</option><option value="shared">{t('共有')}</option></select> : t('個人')}
            <button type="button" disabled={busy} aria-expanded={editing === row.id} onClick={() => setEditing(editing === row.id ? null : row.id)}>{t('{value}（保存先を選ぶ）', { value: sourceFolder?.name ?? (row.parentId ? displayPath(scope, row.parentId) : t('一番上')) })}</button>
            {editing === row.id && <select aria-label={t('{value}行目のフォルダー', { value: index + 1 })} disabled={busy} value={row.parentId ?? ''} onChange={event => update(row.id, { parentId: event.target.value || null })}>
              <option value="">{t('一番上')}</option>
              {sourceFolder && <option value={sourceFolder.id}>{t('取り込み元 / {name}', { name: sourceFolder.name })}</option>}
              {suggestions.size > 0 && <optgroup label={t('保存先の候補')}>{folders.filter(folder => suggestions.has(folder.id)).map(option)}</optgroup>}
              {folders.filter(folder => !suggestions.has(folder.id)).map(option)}
            </select>}
          </>}</td></tr>
      })}</tbody></table></div>
      <div className="modal-actions"><button type="button" className="secondary" disabled={busy} onClick={() => { setBatch(null); setEditing(null); setError('') }}>{t('選び直す')}</button>
        <button type="button" className="primary" disabled={busy || !selectedVisible.length} onClick={() => void submit()}>{busy ? t('保存中') : t('確認して取り込む')}</button></div>
    </>}
  </section></div>
}
