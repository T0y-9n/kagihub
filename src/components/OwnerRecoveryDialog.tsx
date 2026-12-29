import { failureText } from '../i18n/failureText'
import { Eye, EyeOff, KeyRound, LoaderCircle, UserRound, X } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { validateKeyFile, type KeyFileV1 } from '../core'
import { displayPath, type VaultEntry } from '../features/vault/types'
import type { VaultSession } from '../storage/vaultPersistence'
import { listOwnerManagedUsers, unlockManagedPersonalSpace, type OwnerManagedUser } from '../sync/ownerRecovery'
import { getLocale, t } from '../i18n/index.ts'

const KEY_FILE_MAX_BYTES = 1024 * 1024

function statusLabel(status: OwnerManagedUser['status']): string {
  return { invited: t('招待中'), active: t('利用中'), suspended: t('停止中') }[status]
}

export function OwnerRecoveryDialog({ session, onClose, initialUserId }: { session: VaultSession; onClose: () => void; initialUserId?: string }) {
  const [users, setUsers] = useState<OwnerManagedUser[]>([])
  const [selectedUserId, setSelectedUserId] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const [keyFile, setKeyFile] = useState<KeyFileV1 | null>(null)
  const [entries, setEntries] = useState<VaultEntry[]>([])
  const [revealed, setRevealed] = useState<Set<string>>(new Set())
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const selectedUser = users.find((user) => user.id === selectedUserId)
  const sortedEntries = useMemo(() => [...entries].sort((left, right) => displayPath(entries, left.id).localeCompare(displayPath(entries, right.id), getLocale())), [entries])

  useEffect(() => {
    let active = true
    void listOwnerManagedUsers(session).then((result) => {
      if (!active) return
      const managed = result.filter((user) => user.id !== session.identity.userId)
      setUsers(managed); setSelectedUserId(managed.some((user) => user.id === initialUserId) ? initialUserId! : managed[0]?.id ?? '')
    }).catch((caught) => { if (active) setError(failureText(caught, t('利用者一覧を取得できませんでした。'))) })
      .finally(() => { if (active) setBusy(false) })
    return () => { active = false }
  }, [initialUserId, session])

  const loadKeyFile = async (file?: File) => {
    if (!file) return
    if (file.size > KEY_FILE_MAX_BYTES) { setError(t('key ファイルが大きすぎます。')); return }
    try { setKeyFile(await validateKeyFile(JSON.parse(await file.text()) as unknown)); setError('') }
    catch { setKeyFile(null); setError(t('管理者本人の key ファイルを選んでください。')) }
  }
  const unlock = async () => {
    if (!selectedUserId || !keyFile || passphrase.length < 12) return
    setBusy(true); setError(''); setEntries([]); setRevealed(new Set())
    try {
      const opened = (await unlockManagedPersonalSpace(session, selectedUserId, passphrase, keyFile)).entries
      setEntries(opened)
      // Opened: the Owner's secrets are not needed any more.
      setPassphrase(''); setKeyFile(null)
      if (opened.length === 0) setError(t('開けましたが、この利用者の個人領域に項目はありません。'))
    }
    catch (caught) { setError(failureText(caught, t('個人領域を開けませんでした。'))) }
    finally { setBusy(false) }
  }
  const selectUser = (userId: string) => {
    setSelectedUserId(userId); setPassphrase(''); setKeyFile(null); setEntries([]); setRevealed(new Set()); setError('')
  }
  const toggleReveal = (id: string) => setRevealed((current) => {
    const next = new Set(current); if (next.has(id)) next.delete(id); else next.add(id); return next
  })
  const close = () => {
    setPassphrase(''); setKeyFile(null); setEntries([]); setRevealed(new Set()); onClose()
  }

  return <div className="modal-backdrop"><section className="modal owner-recovery-dialog" role="dialog" aria-modal="true" aria-label={t('スタッフの個人領域を引き継ぐ')}>
    <div className="modal-header"><div><span className="eyebrow">Owner</span><h2>{t('スタッフ・退職時の引継ぎ')}</h2></div><button type="button" className="icon-button" onClick={close} aria-label={t('閉じる')}><X /></button></div>
    {busy && users.length === 0 ? <div className="dialog-loading"><LoaderCircle className="spin" />{t('利用者を確認しています…')}</div> : <>
      <label>{t('対象の利用者')}<select value={selectedUserId} onChange={(event) => selectUser(event.target.value)} disabled={entries.length > 0}><option value="">{t('選択してください')}</option>{users.map((user) => <option key={user.id} value={user.id}>{t('{displayName}（{value}）', { displayName: user.displayName, value: statusLabel(user.status) })}</option>)}</select></label>
      {selectedUser && entries.length === 0 && <div className="owner-unlock"><div className="selected-user"><UserRound /><div><strong>{selectedUser.displayName}</strong><span>{selectedUser.email}</span></div></div><p>{t('管理者本人の二重鍵を再入力します。対象スタッフの金庫パスフレーズは不要です。')}</p><label>{t('管理者の金庫パスフレーズ')}<input type="password" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} autoComplete="current-password" /></label>{passphrase.length > 0 && passphrase.length < 12 && <p className="setup-stage-status" aria-live="polite">{t('金庫パスフレーズは12文字以上です。あと{count}文字', { count: 12 - passphrase.length })}</p>}<label className={`keyfile-drop ${keyFile ? 'has-file' : ''}`}><KeyRound /><strong>{keyFile ? t('管理者 key ファイルを確認しました') : t('管理者の.kvkeyを選ぶ')}</strong><input type="file" accept=".kvkey,application/json" onChange={(event) => void loadKeyFile(event.target.files?.[0])} /></label><button type="button" className="primary wide" disabled={!keyFile || passphrase.length < 12 || busy} onClick={() => void unlock()}>{busy ? <LoaderCircle className="spin" /> : <KeyRound size={17} />}{t('読み取り専用で開く')}</button></div>}
      {entries.length > 0 && <div className="managed-entries"><div className="managed-heading"><div><strong>{t('{displayName}の個人領域', { displayName: selectedUser?.displayName ?? '' })}</strong><span>{t('読み取り専用・{count}件', { count: entries.length })}</span></div><button type="button" className="secondary" onClick={() => selectUser(selectedUserId)}>{t('閉じて選び直す')}</button></div>{sortedEntries.map((entry) => <article key={entry.id} className="managed-entry"><span className="managed-path">{t('個人 / {value}', { value: displayPath(entries, entry.id) })}</span><h3>{entry.title}</h3>{entry.url && <span className="managed-url">{entry.url}</span>}{entry.fields.map((field) => { const fieldId = `${entry.id}:${field.id}`; const hidden = field.sensitive && !revealed.has(fieldId); return <div key={field.id} className="managed-field"><span>{t(field.label)}</span><code>{hidden ? '••••••••••••' : field.value}</code>{field.sensitive && <button type="button" className="icon-button" onClick={() => toggleReveal(fieldId)} aria-label={hidden ? t('{label}を表示', { label: t(field.label) }) : t('{label}を隠す', { label: t(field.label) })}>{hidden ? <Eye size={15} /> : <EyeOff size={15} />}</button>}</div>})}</article>)}</div>}
    </>}
    {error && <p className="form-error" role="alert">{error}</p>}
    <p className="local-note">{t('ここで開いた内容は保存・移動しません。ダイアログを閉じると画面から破棄します。')}</p>
  </section></div>
}
