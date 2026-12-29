import { isTauri } from '@tauri-apps/api/core'
import { Download, FileKey2, FileOutput, ShieldCheck, TriangleAlert, X } from 'lucide-react'
import { useEffect, useRef, useState, type ButtonHTMLAttributes, type Ref } from 'react'
import {
  createVerifiedVaultExport,
  downloadVaultExport,
  exportOmissions,
  KDBX_EXPORT_MIN_PASSPHRASE_LENGTH,
  KDBX_EXPORT_SHORT_PASSPHRASE_MESSAGE,
  VaultExportAuthenticationError,
  VaultExportProblem,
  type VaultExportAttachment,
} from '../features/export/vaultExport'
import { cxfCoverage } from '../features/credentialExchange/cxf'
import { loadRememberedKeyFile, pickAndRememberKeyFile, type RememberedKeyFile } from '../features/keyfile/rememberedKeyFile'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { customIconBytes } from '../features/vault/customIcons'
import { sentenceGap, t } from '../i18n'
import { readLocalAttachment, readLocalAttachmentPool, readLocalEntryHistoryLimit, readLocalSpaceProfile, type VaultSession } from '../storage/vaultPersistence'

type ExportFormat = 'csv' | 'kdbx' | 'cxf'

export function ExportQuickAction({ onOpen, buttonRef, onClick, ...buttonProps }: {
  onOpen: () => void
  buttonRef?: Ref<HTMLButtonElement>
} & Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'type'>) {
  return <button {...buttonProps} ref={buttonRef} type="button" onClick={event => {
    onClick?.(event)
    if (!event.defaultPrevented) onOpen()
  }}><FileOutput size={17} />{t('書き出し')}</button>
}

export function ExportDialog({ entries, session, defaultSpace, onExported, onClose }: {
  entries: VaultEntry[]
  session?: VaultSession
  defaultSpace: SpaceKind
  /** Told after a file was handed to the download place, with how many items it holds (for the activity log). */
  onExported?: (count: number) => void
  onClose: () => void
}) {
  const desktop = isTauri()
  const [shared, setShared] = useState(defaultSpace === 'shared')
  const [personal, setPersonal] = useState(defaultSpace === 'personal')
  const [format, setFormat] = useState<ExportFormat>('csv')
  const [protectCsvFormulas, setProtectCsvFormulas] = useState(true)
  const [browserKeyFile, setBrowserKeyFile] = useState<File | null>(null)
  const [rememberedKeyFile, setRememberedKeyFile] = useState<RememberedKeyFile | null>(null)
  const [loadingKeyFile, setLoadingKeyFile] = useState(desktop)
  const [selectingKeyFile, setSelectingKeyFile] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const first = useRef<HTMLInputElement>(null)
  const vaultPassphrase = useRef<HTMLInputElement>(null)
  const exportPassphrase = useRef<HTMLInputElement>(null)
  const exportPassphraseAgain = useRef<HTMLInputElement>(null)
  const active = useRef(true)
  const operation = useRef<AbortController | null>(null)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose
  const current = useRef({ entries, session })
  current.current = { entries, session }

  const clearPassphrases = () => {
    if (vaultPassphrase.current) vaultPassphrase.current.value = ''
    if (exportPassphrase.current) exportPassphrase.current.value = ''
    if (exportPassphraseAgain.current) exportPassphraseAgain.current.value = ''
  }

  const cancelAndClose = () => {
    operation.current?.abort()
    clearPassphrases()
    onCloseRef.current()
  }

  useEffect(() => {
    active.current = true
    first.current?.focus()
    const close = (event: KeyboardEvent) => { if (event.key === 'Escape') cancelAndClose() }
    window.addEventListener('keydown', close)
    return () => { active.current = false; operation.current?.abort(); clearPassphrases(); window.removeEventListener('keydown', close) }
  }, [])

  useEffect(() => {
    if (!desktop) return
    let mounted = true
    void loadRememberedKeyFile()
      .then((value) => { if (mounted && value) setRememberedKeyFile(value) })
      .catch(() => { if (mounted) setError(t('記憶済み key ファイルを読み込めません。選び直してください。')) })
      .finally(() => { if (mounted) setLoadingKeyFile(false) })
    return () => { mounted = false }
  }, [desktop])

  const spaces = (): SpaceKind[] => [...(shared ? ['shared' as const] : []), ...(personal ? ['personal' as const] : [])]
  const selectedCount = entries.filter((entry) => entry.kind !== 'group' && spaces().includes(entry.space)).length
  const writtenCount = format === 'cxf' ? cxfCoverage(entries.filter((entry) => spaces().includes(entry.space))).written : selectedCount
  const encrypted = format === 'kdbx'
  const submitLabel = encrypted ? t('暗号化して {count} 件を書き出す', { count: writtenCount }) : t('暗号化なしで {count} 件を書き出す', { count: writtenCount })

  const chooseDesktopKeyFile = async () => {
    setSelectingKeyFile(true); setError('')
    try {
      const selected = await pickAndRememberKeyFile()
      if (selected) setRememberedKeyFile(selected)
    } catch { setError(t('key ファイルを読み込めませんでした。')) }
    finally { setSelectingKeyFile(false) }
  }

  const keyFileValue = async (): Promise<unknown> => {
    if (rememberedKeyFile) return rememberedKeyFile.value
    if (browserKeyFile) return JSON.parse(await browserKeyFile.text()) as unknown
    return null
  }

  const collectAttachments = async (exportEntries: readonly VaultEntry[], selectedSpaces: SpaceKind[], snapshot: VaultSession, signal: AbortSignal): Promise<VaultExportAttachment[]> => {
    const found: VaultExportAttachment[] = []
    const seen = new Set<string>()
    const pools = new Map<SpaceKind, Awaited<ReturnType<typeof readLocalAttachmentPool>>>()
    for (const entry of exportEntries) {
      signal.throwIfAborted()
      if (!selectedSpaces.includes(entry.space)) continue
      // The item icon goes to KeePass Meta/CustomIcons; it comes from the same content pool as files.
      if (entry.customIcon && entry.kind !== 'group' && !seen.has(`${entry.space}:${entry.customIcon}`)) {
        const pool = pools.get(entry.space) ?? await readLocalAttachmentPool(entry.space, snapshot)
        pools.set(entry.space, pool)
        const bytes = await customIconBytes(pool, entry.customIcon)
        if (bytes) {
          seen.add(`${entry.space}:${entry.customIcon}`)
          found.push({ space: entry.space, sha256: entry.customIcon, name: t('項目の絵柄'), bytes })
        }
      }
      for (const attachment of entry.attachments ?? []) {
        signal.throwIfAborted()
        const key = `${entry.space}:${attachment.sha256}`
        if (seen.has(key)) continue
        seen.add(key)
        found.push({ space: entry.space, sha256: attachment.sha256, name: attachment.name,
          bytes: await readLocalAttachment(entry.space, attachment, snapshot) })
      }
    }
    return found
  }

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (busy) return
    setError(''); setMessage('')
    const selectedSpaces = spaces()
    const snapshot = session
    if (!snapshot || selectedSpaces.length === 0) { setError(t('書き出す金庫を選んでください。')); return }
    const passphrase = vaultPassphrase.current?.value ?? ''
    if (!passphrase) { setError(t('金庫パスフレーズを入力してください。')); return }
    const keepassPassphrase = exportPassphrase.current?.value ?? ''
    if (format === 'kdbx' && keepassPassphrase.length < KDBX_EXPORT_MIN_PASSPHRASE_LENGTH) {
      setError(t(KDBX_EXPORT_SHORT_PASSPHRASE_MESSAGE)); return
    }
    if (format === 'kdbx' && keepassPassphrase !== (exportPassphraseAgain.current?.value ?? '')) {
      setError(t('KeePass用パスワードを同じ内容で2回入力してください。')); return
    }
    // Checked before the fields are emptied, so a forgotten key file does not cost the typed passphrases.
    if (!rememberedKeyFile && !browserKeyFile) { setError(t('解錠に使う key ファイルを選んでください。')); return }
    const controller = new AbortController()
    operation.current = controller
    clearPassphrases()
    setBusy(true)
    try {
      let keyFile: unknown
      try { keyFile = await keyFileValue() }
      catch { if (active.current) setError(t('key ファイルを読み込めませんでした。')); return }
      controller.signal.throwIfAborted()
      if (!keyFile) { setError(t('解錠に使う key ファイルを選んでください。')); return }
      // A KDBX holds one HistoryMaxItems; with both spaces selected the wider limit is written so KeePass trims neither.
      const limits = format === 'kdbx' ? await Promise.all(selectedSpaces.map((space) => readLocalEntryHistoryLimit(space, snapshot))) : []
      const historyMaxItems = limits.length === 0 ? undefined : limits.includes(null) ? null : Math.max(...limits.map(Number))
      // KeePass Meta (DefaultUserName / DatabaseDescription) comes from the spaces being exported.
      const profiles = format === 'kdbx'
        ? Object.fromEntries(await Promise.all(selectedSpaces.map(async (space) => [space, await readLocalSpaceProfile(space, snapshot)] as const)))
        : undefined
      const file = await createVerifiedVaultExport({
        passphrase, keyFile, envelope: snapshot.shared.envelope, userId: snapshot.identity.userId, entries, spaces: selectedSpaces, format,
        csvMode: protectCsvFormulas ? 'spreadsheet' : 'migration',
        exportPassphrase: keepassPassphrase, signal: controller.signal, historyMaxItems, ...(profiles ? { profiles } : {}),
        attachments: format === 'kdbx' ? async (exportEntries) => {
          if (!active.current || current.current.session !== snapshot || current.current.entries !== entries) throw new Error('Vault state changed')
          return collectAttachments(exportEntries, selectedSpaces, snapshot, controller.signal)
        } : [],
      })
      if (!active.current || current.current.session !== snapshot || current.current.entries !== entries) {
        setError(t('金庫が更新または施錠されました。ファイルは保存していません。')); return
      }
      const filename = `kagihub-export-${new Date().toISOString().slice(0, 10)}.${file.extension}`
      downloadVaultExport(file, filename)
      onExported?.(file.count)
      setMessage(t('{count}件を {filename} として、設定されたダウンロード先へ保存しました。使い終えたら削除してください。', { count: file.count, filename })
        + (file.unresolvedReferences ? sentenceGap() + t('{count}件の項目は、参照先を読めないため {REF:…} の文字のまま書き出しました。', { count: file.unresolvedReferences }) : ''))
    } catch (reason) {
      if (active.current) setError(reason instanceof VaultExportAuthenticationError
          ? t('金庫パスフレーズまたは key ファイルが正しくありません。書き出していません。')
          : reason instanceof DOMException && reason.name === 'AbortError' ? t('書き出しを取り消しました。ファイルは保存していません。')
          : reason instanceof VaultExportProblem ? reason.message
          : t('書き出しファイルを作成できませんでした。ファイルは保存していません。'))
    }
    finally { clearPassphrases(); if (operation.current === controller) operation.current = null; if (active.current) setBusy(false) }
  }

  const omissions = exportOmissions(entries, spaces(), format)

  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) cancelAndClose() }}>
    <section className="modal backup-dialog export-dialog" role="dialog" aria-modal="true" aria-label={t('金庫を書き出す')}>
      <div className="modal-header"><h2>{t('金庫を書き出す')}</h2><button type="button" className="icon-button" onClick={cancelAndClose} aria-label={t('閉じる')}><X /></button></div>
      <form onSubmit={(event) => void submit(event)}>
        <div className="export-dialog-body">
          <div className={`backup-boundary export-boundary ${encrypted ? 'encrypted' : 'unencrypted'}`} aria-live="polite">
            {encrypted ? <ShieldCheck aria-hidden="true" /> : <TriangleAlert aria-hidden="true" />}
            <div>
              <strong>{encrypted ? t('書き出しファイルは暗号化されます') : t('暗号化されないファイルができます')}</strong>
              <span>{encrypted
                ? t('開くには、ここで設定する KeePass 用パスワードが必要です。')
                : t('{format} はファイルを開くと内容をそのまま読めます。使い終えたら削除してください。', { format: format.toUpperCase() })}</span>
            </div>
          </div>
          <fieldset className="sync-conflict-choices"><legend>{t('書き出す金庫（{selectedCount}件）', { selectedCount })}</legend>
            <label className={shared ? 'selected' : ''}><input ref={first} type="checkbox" checked={shared} onChange={(event) => setShared(event.target.checked)} aria-label={t('共有を書き出す')} /><span><strong>{t('共有の金庫')}</strong><small>{t('{count}件', { count: entries.filter((entry) => entry.space === 'shared' && entry.kind !== 'group').length })}</small></span></label>
            <label className={personal ? 'selected' : ''}><input type="checkbox" checked={personal} onChange={(event) => setPersonal(event.target.checked)} aria-label={t('個人を書き出す')} /><span><strong>{t('個人の金庫')}</strong><small>{t('{count}件', { count: entries.filter((entry) => entry.space === 'personal' && entry.kind !== 'group').length })}</small></span></label>
          </fieldset>
          <fieldset className="sync-conflict-choices export-format-choices"><legend>{t('ファイル形式')}</legend>
            <label className={format === 'csv' ? 'selected' : ''}><input type="radio" name="export-format" checked={format === 'csv'} onChange={() => setFormat('csv')} aria-label={t('CSV形式')} /><span><strong>CSV</strong><small>{t('1Password・Bitwarden・Chrome向け。添付ファイルはCSVに入りません。パスキーの秘密鍵もCSVに入りません。')}</small></span></label>
            <label className={format === 'cxf' ? 'selected' : ''}><input type="radio" name="export-format" checked={format === 'cxf'} onChange={() => setFormat('cxf')} aria-label={t('CXF形式')} /><span><strong>CXF 1.0</strong><small>{t('パスキーも持ち出せる新しい共通形式です。読み込める製品はまだ限られます。')}</small></span></label>
            <label className={format === 'kdbx' ? 'selected' : ''}><input type="radio" name="export-format" checked={format === 'kdbx'} onChange={() => setFormat('kdbx')} aria-label={t('KeePass KDBX形式')} /><span><strong>KeePass KDBX</strong><small>{t('別のパスワードで暗号化し、添付ファイルも含めます。')}</small></span></label>
          </fieldset>
          {omissions.length > 0 && <p className="dialog-lead">{t('この形式には入らない物')}: {omissions.map((item) => t('{label}（{count}件）', { label: t(item.label), count: item.count })).join(t('・'))}</p>}
          {format === 'csv' && <fieldset className="sync-conflict-choices export-format-choices"><legend>{t('CSV の設定')}</legend>
            <label className={protectCsvFormulas ? 'selected' : ''}><input type="checkbox" checked={protectCsvFormulas} onChange={(event) => setProtectCsvFormulas(event.target.checked)} /><span><strong>{t('表計算ソフトで式を無効にする')}</strong><small>{t('他の管理ソフトに元の値を移す場合は外してください。')}</small></span></label>
          </fieldset>}
          <div className="form-grid">
            <label className="span-2">{t('金庫パスフレーズ')}<input ref={vaultPassphrase} type="password" autoComplete="current-password" aria-label={t('書き出し前の金庫パスフレーズ')} /></label>
            {desktop
              ? <button type="button" className="secondary span-2" disabled={selectingKeyFile || loadingKeyFile} onClick={() => void chooseDesktopKeyFile()}><FileKey2 size={17} />{rememberedKeyFile?.name ?? (loadingKeyFile ? t('記憶済み key ファイルを確認中…') : t('解錠に使う key ファイルを選ぶ'))}</button>
              : <label className="span-2">{t('解錠に使う key ファイル')}<input type="file" accept=".kvkey,application/json" onChange={(event) => setBrowserKeyFile(event.target.files?.[0] ?? null)} /></label>}
            {format === 'kdbx' && <>
              <label>{t('KeePass用パスワード')}<input ref={exportPassphrase} type="password" autoComplete="new-password" aria-label={t('KeePass用パスワード')} /></label>
              <label>{t('KeePass用パスワード（確認）')}<input ref={exportPassphraseAgain} type="password" autoComplete="new-password" aria-label={t('KeePass用パスワードの確認')} /></label>
            </>}
          </div>
        </div>
        {error && <p className="form-error" role="alert">{error}</p>}
        {message && <p className="form-success" role="status">{message}</p>}
        <div className="modal-actions">
          <button type="button" className="secondary" onClick={cancelAndClose}>{t('閉じる')}</button>
          <button type="submit" className={encrypted ? 'primary' : 'primary export-unencrypted-action'} disabled={busy || loadingKeyFile || selectingKeyFile || selectedCount === 0}>
            <Download size={17} aria-hidden="true" />{busy ? t('書き出しファイルを作成中…') : submitLabel}
          </button>
        </div>
      </form>
    </section>
  </div>
}
