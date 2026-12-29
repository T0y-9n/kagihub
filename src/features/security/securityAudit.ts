import type { AuditKind, SpaceKind, VaultEntry } from '../vault/types'
import { t, tKey } from '../../i18n/translate'

export interface AuditIssue {
  space: SpaceKind
  id: string
  kinds: readonly AuditKind[]
}

export interface VaultSafetyScore {
  score: number
  label: 'よい' | '気をつける' | '直す'
  healthy: number
  total: number
  excluded: number
}

export const AUDIT_KIND_LABELS: Record<AuditKind, string> = {
  weak: tKey('弱い・未登録'),
  reused: tKey('使い回し'),
  breached: tKey('漏えい'),
  old: tKey('更新期限'),
  'site-breach': tKey('サイトの流出'),
  'two-factor': tKey('二段階認証'),
  expiry: tKey('有効期限'),
  duplicate: tKey('重なった項目'),
  http: tKey('暗号化されていないサイト'),
  similar: tKey('似たパスワード'),
}

/**
 * How much of an entry a finding takes away from the score. An http address only exposes what is typed on
 * that one site, so it weighs half of a weak or reused password; an entry counts by its heaviest finding.
 */
const AUDIT_KIND_WEIGHT: Partial<Record<AuditKind, number>> = { http: 0.5 }
const weightOf = (kind: AuditKind) => AUDIT_KIND_WEIGHT[kind] ?? 1

const auditKinds = new Set<AuditKind>(Object.keys(AUDIT_KIND_LABELS) as AuditKind[])
const entryKey = (space: SpaceKind, id: string) => `${space}/${id}`

export function auditIgnoredKinds(entry: Pick<VaultEntry, 'auditIgnore'>): AuditKind[] {
  return entry.auditIgnore?.kinds.filter((kind): kind is AuditKind => auditKinds.has(kind)) ?? []
}

export function isAuditIgnored(entry: Pick<VaultEntry, 'auditIgnore'>, kind: AuditKind): boolean {
  return auditIgnoredKinds(entry).includes(kind)
}

export function updateAuditIgnore(
  entry: VaultEntry,
  kinds: readonly AuditKind[],
  ignored: boolean,
  at: string,
  canWriteShared: boolean,
): VaultEntry {
  if (entry.space === 'shared' && !canWriteShared) throw new Error(t('共有金庫の編集権限が必要です。'))
  const nextKinds = new Set(auditIgnoredKinds(entry))
  for (const kind of kinds) {
    if (ignored) nextKinds.add(kind)
    else nextKinds.delete(kind)
  }
  if (nextKinds.size === 0) {
    const { auditIgnore: _removed, ...rest } = entry
    return rest
  }
  return { ...entry, auditIgnore: { kinds: [...nextKinds], at } }
}

export function buildVaultSafetyScore(entries: readonly VaultEntry[], issues: readonly AuditIssue[]): VaultSafetyScore {
  const issueKinds = new Map<string, Set<AuditKind>>()
  for (const issue of issues) {
    const kinds = issueKinds.get(entryKey(issue.space, issue.id)) ?? new Set<AuditKind>()
    for (const kind of issue.kinds) kinds.add(kind)
    issueKinds.set(entryKey(issue.space, issue.id), kinds)
  }

  let healthy = 0, total = 0, excluded = 0, credit = 0
  for (const entry of entries) {
    if (entry.archived || entry.kind !== 'login' || entry.signInWith) continue
    const found = issueKinds.get(entryKey(entry.space, entry.id)) ?? new Set<AuditKind>()
    const ignored = new Set(auditIgnoredKinds(entry))
    const visible = [...found].filter(kind => !ignored.has(kind))
    if (found.size > 0 && visible.length === 0) { excluded += 1; continue }
    total += 1
    if (visible.length === 0) healthy += 1
    credit += 1 - Math.max(0, ...visible.map(weightOf))
  }
  const score = total === 0 ? 100 : Math.round(credit / total * 100)
  return { score, label: score >= 80 ? tKey('よい') : score >= 50 ? tKey('気をつける') : tKey('直す'), healthy, total, excluded }
}
