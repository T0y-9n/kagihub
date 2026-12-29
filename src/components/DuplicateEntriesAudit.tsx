import { useMemo, useState } from 'react'
import { canMergeDuplicateGroup, findDuplicateEntryGroups, type DuplicateEntryGroup } from '../features/vault/duplicateEntries'
import { getEntryPath, type VaultEntry } from '../features/vault/types'
import { getFormatLocale, t } from '../i18n'

function entryPlace(entries: readonly VaultEntry[], entry: VaultEntry): string {
  const parents = getEntryPath(entries.filter((candidate) => candidate.space === entry.space), entry.id).slice(0, -1).map((item) => item.title)
  const space = entry.space === 'personal' ? t('個人') : t('共有')
  return parents.length > 0 ? `${space} / ${parents.join(' / ')}` : t('{space}の直下', { space })
}

function updatedLabel(value: string): string {
  const time = Date.parse(value)
  return Number.isFinite(time) ? new Date(time).toLocaleString(getFormatLocale()) : t('日時不明')
}

export function DuplicateEntriesAudit({ entries, onMerge, onIgnore, canMergeShared = false }: {
  entries: VaultEntry[]
  onMerge?: (group: DuplicateEntryGroup, keeperId: string) => Promise<void>
  onIgnore?: (entries: VaultEntry[]) => void | Promise<void>
  canMergeShared?: boolean
}) {
  const groups = useMemo(() => findDuplicateEntryGroups(entries), [entries])
  const [keepers, setKeepers] = useState<Record<string, string>>({})
  const [busyKey, setBusyKey] = useState('')
  const [error, setError] = useState('')

  const merge = async (group: DuplicateEntryGroup) => {
    const keeperId = keepers[group.key]
    if (!keeperId || !onMerge || busyKey || !canMergeDuplicateGroup(group, canMergeShared)) return
    setBusyKey(group.key); setError('')
    try { await onMerge(group, keeperId) }
    catch { setError(t('まとめられませんでした。金庫を開き直して、もう一度選んでください。')) }
    finally { setBusyKey('') }
  }

  return <section className="password-audit" aria-labelledby="duplicate-entry-title">
    <h3 id="duplicate-entry-title">{t('重なった項目')}</h3>
    <div className={groups.length > 0 ? 'breach-result warning' : 'breach-result clear'} role="status">
      <strong>{groups.length > 0 ? t('重なった組が{groupsCount}組あります', { groupsCount: groups.length }) : t('重なった項目はありません')}</strong>
      <small>{t('同じ金庫で、サイトとIDが同じログインだけを比べます。IDやパスワードの値は表示しません。')}</small>
    </div>
    {groups.map((group, groupIndex) => {
      const canMerge = canMergeDuplicateGroup(group, canMergeShared)
      return <fieldset className="auto-lock-options" key={group.key}>
      <legend>{t('組{number}・{host}・パスワードは', { number: groupIndex + 1, host: group.host })}{group.passwordsMatch ? t('同じです') : t('違います')}</legend>
      {group.entries.map((entry, entryIndex) => {
        const place = entryPlace(entries, entry)
        return <label className="duplicate-entry-option" key={entry.id}>
          <input type="radio" name={`duplicate-entry-${groupIndex}`} checked={keepers[group.key] === entry.id} disabled={!canMerge}
            aria-label={t('組{value}の候補{value2}「{title}」を残す（{place}）', { value: groupIndex + 1, value2: entryIndex + 1, title: entry.title, place })}
            onChange={() => setKeepers((current) => ({ ...current, [group.key]: entry.id }))} />
          <span><strong>{entry.title}</strong><small>{t('場所：{place}・更新：{updatedLabel}', { place, updatedLabel: updatedLabel(entry.updatedAt) })}</small></span>
        </label>
      })}
      {!canMerge && <small>{t('共有金庫の編集権限が必要です。')}</small>}
      <button type="button" className="secondary" disabled={!keepers[group.key] || !onMerge || Boolean(busyKey) || !canMerge}
        aria-label={t('組{value}をまとめる（{length}件から1件を残す）', { value: groupIndex + 1, length: group.entries.length })}
        onClick={() => void merge(group)}>{busyKey === group.key ? t('まとめています…') : t('選んだ項目を残してまとめる')}</button>
      <button type="button" className="secondary" disabled={!onIgnore || !canMerge}
        aria-label={t('組{value}の項目をこの点検から外す', { value: groupIndex + 1 })} onClick={() => void onIgnore?.(group.entries)}>{t('この点検から外す')}</button>
    </fieldset>
    })}
    {error && <p className="form-error" role="alert">{error}</p>}
  </section>
}
