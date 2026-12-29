import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { formatDay } from '../features/security/passwordAge'
import { buildVaultStatistics, kindSearchQuery, STATISTIC_SEARCH, type VaultSpaceStatistics } from '../features/security/vaultStatistics'
import { kindLabel } from '../features/vault/itemKinds'
import type { EntryKind, SpaceKind, VaultEntry } from '../features/vault/types'
import { getFormatLocale, t, tKey } from '../i18n'
import { formatBytes } from '../i18n/formatBytes'

// The folded "Vault statistics" heading of the security window (KeePassXC Database Reports > Statistics).
// Nothing is counted until the heading is opened; the trash is read from storage only then.

type DeletedCounts = Record<SpaceKind, number>
type OnSearch = (space: SpaceKind, query: string) => void

const SPACES = [['personal', tKey('個人')], ['shared', tKey('共有')]] as const

const count = (value: number | null) => value === null ? '—' : t('{toLocaleString}件', { toLocaleString: value.toLocaleString(getFormatLocale()) })

interface StatisticRow {
  label: string
  value: (stats: VaultSpaceStatistics) => ReactNode
  /** The count a search shows as it is, and the search; absent = a plain number. */
  search?: { count: (stats: VaultSpaceStatistics) => number; query: string }
}

function rowsFor(kinds: EntryKind[]): StatisticRow[] {
  const searchable = (label: string, key: keyof typeof STATISTIC_SEARCH): StatisticRow => ({
    label, value: stats => count(stats[key]), search: { count: stats => stats[key], query: STATISTIC_SEARCH[key] } })
  return [
    { label: t('項目'), value: stats => count(stats.entries) },
    ...kinds.map((kind): StatisticRow => ({ label: kindLabel(kind), value: stats => count(stats.kinds[kind] ?? 0),
      search: { count: stats => stats.kinds[kind] ?? 0, query: kindSearchQuery(kind) } })),
    searchable(t('フォルダー'), 'folders'),
    { label: t('タグ'), value: stats => count(stats.tags) },
    searchable(t('添付のある項目'), 'attachmentEntries'),
    { label: t('添付の数'), value: stats => count(stats.attachments) },
    { label: t('添付の合計の大きさ'), value: stats => formatBytes(stats.attachmentBytes) },
    { label: t('パスワードを持つ項目'), value: stats => count(stats.passwords) },
    { label: t('パスワードの平均の長さ'), value: stats => stats.averagePasswordLength === null ? '—' : t('{averagePasswordLength}文字', { averagePasswordLength: stats.averagePasswordLength }) },
    { label: t('弱いパスワード'), value: stats => count(stats.weak) },
    { label: t('使い回しのパスワード'), value: stats => count(stats.reused) },
    { label: t('更新期限を過ぎたパスワード'), value: stats => count(stats.expired) },
    { label: t('http:// のままのログイン'), value: stats => count(stats.http) },
    { label: t('一番古いパスワードの変更'), value: stats => stats.oldestPasswordDays === null ? '—'
      : <>{t('{toLocaleString}日前', { toLocaleString: stats.oldestPasswordDays.toLocaleString(getFormatLocale()) })}<small>{t('（{formatDay}）', { formatDay: formatDay(stats.oldestPasswordChangedAt!) })}</small></> },
    { label: t('1 年以上変えていないパスワード'), value: stats => count(stats.unchangedOverYear) },
    searchable(t('ワンタイム（TOTP）のある項目'), 'totp'),
    searchable(t('パスキー'), 'passkeys'),
    { label: t('アーカイブ'), value: stats => count(stats.archived) },
    { label: t('ごみ箱'), value: stats => count(stats.trash) },
  ]
}

export function VaultStatisticsTable({ entries, deleted = null, onSearch }: {
  entries: readonly VaultEntry[]
  deleted?: DeletedCounts | null
  onSearch?: OnSearch
}) {
  const stats = useMemo(() => buildVaultStatistics(entries, { deleted }), [entries, deleted])
  const rows = rowsFor(Object.keys(stats.total.kinds) as EntryKind[])
  return <table className="vault-statistics-table">
    <thead><tr><th scope="col">{t('数えた物')}</th>{SPACES.map(([, label]) => <th key={label} scope="col">{t(label)}</th>)}<th scope="col">{t('合計')}</th></tr></thead>
    <tbody>{rows.map(row => <tr key={row.label}>
      <th scope="row">{row.label}</th>
      {SPACES.map(([space, spaceLabel]) => {
        const value = row.value(stats[space])
        const found = row.search?.count(stats[space]) ?? 0
        return <td key={space}>{row.search && onSearch && found > 0
          ? <button type="button" className="vault-statistics-search" aria-label={t('{spaceLabel}の{label} {found}件を検索で開く', { spaceLabel: t(spaceLabel), label: row.label, found })}
            onClick={() => onSearch(space, row.search!.query)}>{value}</button>
          : value}</td>
      })}
      <td>{row.value(stats.total)}</td>
    </tr>)}</tbody>
  </table>
}

function OpenedStatistics({ entries, onSearch, onCountDeleted }: {
  entries: readonly VaultEntry[]
  onSearch?: OnSearch
  onCountDeleted?: () => Promise<DeletedCounts>
}) {
  const [deleted, setDeleted] = useState<DeletedCounts | null>(null)
  const [trashState, setTrashState] = useState<'counting' | 'failed' | 'done'>(onCountDeleted ? 'counting' : 'done')
  useEffect(() => {
    if (!onCountDeleted) return
    let active = true
    onCountDeleted()
      .then(next => { if (active) { setDeleted(next); setTrashState('done') } })
      .catch(() => { if (active) setTrashState('failed') })
    return () => { active = false }
  }, [onCountDeleted])
  return <>
    <p>{t('点検から外した項目も数えます。下線の数を押すと、その金庫の検索へ移ります。パスワードの値と長さの内訳は出しません。')}</p>
    {trashState === 'counting' && <p role="status">{t('ごみ箱を数えています…')}</p>}
    {trashState === 'failed' && <p role="alert">{t('ごみ箱を読み取れませんでした。')}</p>}
    <VaultStatisticsTable entries={entries} deleted={deleted} onSearch={onSearch} />
  </>
}

export function VaultStatistics({ entries, onSearch, onCountDeleted }: {
  entries: readonly VaultEntry[]
  onSearch?: OnSearch
  /** Reads how many items each space holds in the recently-deleted store. */
  onCountDeleted?: () => Promise<DeletedCounts>
}) {
  const [open, setOpen] = useState(false)
  return <details className="vault-statistics" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>{t('金庫の統計')}</summary>
    {open && <OpenedStatistics entries={entries} onSearch={onSearch} onCountDeleted={onCountDeleted} />}
  </details>
}
