import { X } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { UseOnlyScopeKind } from '../core/useOnlySharing'
import type { UseOnlyLedgerRecord } from '../core/useOnlySharing'
import { displayPath, type VaultEntry } from '../features/vault/types'
import { t } from '../i18n/index.ts'

export interface UseOnlyShareRecipient {
  id: string
  label: string
}

export interface UseOnlyShareDraft {
  entry_id: string
  display_title: string
  category_path: string
  allowed_origins: string[]
}

export function originFromEntryUrl(url: string): string | null {
  try {
    const parsed = new URL(url)
    if (parsed.protocol !== 'https:') return null
    return parsed.origin
  } catch {
    return null
  }
}

function descendants(entries: readonly VaultEntry[], parentId: string): VaultEntry[] {
  const kids = entries.filter((entry) => entry.parentId === parentId)
  return [...kids, ...kids.flatMap((child) => descendants(entries, child.id))]
}

export function collectUseOnlyDrafts(
  entries: readonly VaultEntry[],
  scopeKind: UseOnlyScopeKind,
  scopeRootId: string,
  cardOrigins: Readonly<Record<string, string>> = {},
): UseOnlyShareDraft[] {
  const pool = scopeKind === 'entry'
    ? entries.filter((entry) => entry.id === scopeRootId)
    : scopeKind === 'folder'
      ? descendants(entries, scopeRootId)
      : entries.filter((entry) => entry.space === scopeRootId)
  const drafts: UseOnlyShareDraft[] = []
  for (const entry of pool) {
    if (entry.kind !== 'login' && !(scopeKind === 'entry' && entry.kind === 'card')) continue
    const origin = originFromEntryUrl(entry.kind === 'card' ? cardOrigins[entry.id] ?? '' : entry.url)
    if (!origin) continue
    drafts.push({
      entry_id: entry.id,
      display_title: entry.title,
      category_path: displayPath(entries.filter((item) => item.space === entry.space), entry.id),
      allowed_origins: [origin],
    })
  }
  return drafts
}

/** The vaults the given items come from. The caller hands in one open vault, so the other has nothing to share. */
export function shareableSpaces(entries: readonly VaultEntry[]): VaultEntry['space'][] {
  return (['shared', 'personal'] as const).filter((space) => entries.some((entry) => entry.space === space))
}

export function UseOnlyShareDialog({
  recipients,
  entries,
  busy = false,
  error = '',
  onShare,
  onOpenSync,
  owned = [],
  onRevoke,
  onRetry,
  onReseal,
  onClose,
}: {
  recipients: UseOnlyShareRecipient[]
  entries: VaultEntry[]
  busy?: boolean
  error?: string
  onOpenSync?: () => void
  onShare: (input: {
    recipientUserId: string
    scopeKind: UseOnlyScopeKind
    scopeRootId: string
    drafts: UseOnlyShareDraft[]
  }) => void
  owned?: UseOnlyLedgerRecord[]
  onRevoke?: (record: UseOnlyLedgerRecord) => void
  onRetry?: (record: UseOnlyLedgerRecord) => void
  onReseal?: (record: UseOnlyLedgerRecord) => void
  onClose: () => void
}) {
  const groups = useMemo(() => entries.filter((entry) => entry.kind === 'group'), [entries])
  const shareableEntries = useMemo(() => entries.filter((entry) => entry.kind === 'login' || entry.kind === 'card'), [entries])
  const [recipientUserId, setRecipientUserId] = useState('')
  const [scopeKind, setScopeKind] = useState<UseOnlyScopeKind>('entry')
  const [entryId, setEntryId] = useState(shareableEntries[0]?.id ?? '')
  const [cardOrigin, setCardOrigin] = useState('')
  const [folderId, setFolderId] = useState(groups[0]?.id ?? '')
  const spaces = useMemo(() => shareableSpaces(entries), [entries])
  const [spaceRoot, setSpaceRoot] = useState<VaultEntry['space']>(spaces[0] ?? 'shared')
  const scopeRootId = scopeKind === 'entry' ? entryId : scopeKind === 'folder' ? folderId : spaceRoot
  const selectedEntry = shareableEntries.find((entry) => entry.id === entryId)
  const drafts = useMemo(
    () => collectUseOnlyDrafts(entries, scopeKind, scopeRootId, selectedEntry?.kind === 'card' ? { [entryId]: cardOrigin.trim() } : {}),
    [cardOrigin, entries, entryId, scopeKind, scopeRootId, selectedEntry?.kind],
  )

  return <div className="modal-backdrop"><section className="modal" role="dialog" aria-modal="true" aria-label={t('自動入力専用で共有')}>
    <div className="modal-header"><div><h2>{t('自動入力専用で共有')}</h2></div><button type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    {onOpenSync && <div className="backup-boundary use-only-sync-notice">
      <strong>{t('先に同期を設定してください')}</strong>
      <button type="button" className="secondary" onClick={onOpenSync}>{t('同期設定を開く')}</button>
    </div>}
    <p className="dialog-lead">{t('相手の鍵ハブの画面に値は出ません。許可したサイトへの自動入力だけを渡します。ただし、入力された後のページを調べれば値は読めます。')}</p>
    <div className="form-grid">
      <label>{t('共有する相手')}
        <select value={recipientUserId} onChange={(event) => setRecipientUserId(event.target.value)} aria-label={t('共有する相手')}
          disabled={recipients.length === 0} aria-describedby={recipients.length === 0 ? 'use-only-no-recipients' : undefined}>
          <option value="" disabled>{t('相手を選ぶ')}</option>
          {recipients.map((recipient) => <option key={recipient.id} value={recipient.id}>{recipient.label}</option>)}
        </select>
        {recipients.length === 0 && <span id="use-only-no-recipients">{t('共有できる職員がいません')}</span>}
      </label>
      <label>{t('共有する範囲')}
        <select value={scopeKind} onChange={(event) => setScopeKind(event.target.value as UseOnlyScopeKind)} aria-label={t('共有する範囲')}>
          <option value="entry">{t('個別項目')}</option>
          <option value="folder">{t('フォルダー')}</option>
          <option value="space">{t('金庫全体')}</option>
        </select>
      </label>
      {scopeKind === 'entry' && <label>{t('共有する項目')}
        <select value={entryId} onChange={(event) => setEntryId(event.target.value)} aria-label={t('共有する項目')}>
          {shareableEntries.map((entry) => <option key={entry.id} value={entry.id}>{entry.title}</option>)}
        </select>
      </label>}
      {scopeKind === 'entry' && selectedEntry?.kind === 'card' && <label>{t('支払いサイトの URL（HTTPS）')}
        <input value={cardOrigin} onChange={(event) => setCardOrigin(event.target.value)} placeholder="https://shop.example.test" inputMode="url" />
      </label>}
      {scopeKind === 'folder' && <label>{t('共有するフォルダー')}
        <select value={folderId} onChange={(event) => setFolderId(event.target.value)} aria-label={t('共有するフォルダー')}>
          {groups.map((entry) => <option key={entry.id} value={entry.id}>{entry.title}</option>)}
        </select>
      </label>}
      {scopeKind === 'space' && <label>{t('共有する金庫')}
        <select value={spaceRoot} onChange={(event) => setSpaceRoot(event.target.value as VaultEntry['space'])} aria-label={t('共有する金庫')}>
          {spaces.includes('shared') && <option value="shared">{t('共有の金庫ぜんぶ')}</option>}
          {spaces.includes('personal') && <option value="personal">{t('個人の金庫ぜんぶ')}</option>}
        </select>
      </label>}
    </div>
    <div className="use-only-origin-review"><strong>{t('共有対象と許可するサイト')}</strong>
      {drafts.length === 0 ? <p>{t('HTTPSのURLが必要です')}</p> : <table><thead><tr><th>{t('対象')}</th><th>{t('入力を許すサイト')}</th></tr></thead><tbody>
        {drafts.map((draft) => <tr key={draft.entry_id}><td>{draft.display_title}</td><td>{draft.allowed_origins.join(t('、'))}</td></tr>)}
      </tbody></table>}
    </div>
    {error && <p className="dialog-lead" role="alert">{error}</p>}
    <button
      type="button"
      className="primary wide"
      disabled={busy || !!onOpenSync || !recipientUserId || !scopeRootId || drafts.length === 0}
      onClick={() => onShare({ recipientUserId, scopeKind, scopeRootId, drafts })}
    >{t('自動入力専用で共有')}</button>
    {owned.length > 0 && <section className="use-only-owned"><h3>{t('共有中・送信待ち')}</h3><ul>
      {owned.map((record) => <li key={record.id}><span>{record.catalog.map((entry) => entry.display_title).join(t('、'))} · {record.share.revoked_at ? t('解除済み') : record.publishState === 'pending' ? t('送信待ち') : t('共有中')}</span>
        {!record.share.revoked_at && record.publishState === 'pending' && onRetry && <button type="button" disabled={busy} onClick={() => onRetry(record)}>{t('再送')}</button>}
        {!record.share.revoked_at && record.publishState !== 'pending' && onReseal && <button type="button" disabled={busy} onClick={() => onReseal(record)}>{t('受け手の端末へ送り直す')}</button>}
        {!record.share.revoked_at && onRevoke && <button type="button" disabled={busy} onClick={() => onRevoke(record)}>{t('共有解除')}</button>}
      </li>)}
    </ul></section>}
  </section></div>
}
