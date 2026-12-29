import type { GeneratedPasswordHistoryItem, VaultSettings } from '../../core'

export const GENERATED_PASSWORD_HISTORY_LIMIT = 50
export const GENERATED_PASSWORD_HISTORY_DAYS = 30

const RETENTION_MS = GENERATED_PASSWORD_HISTORY_DAYS * 24 * 60 * 60 * 1_000

function validItem(value: unknown): value is GeneratedPasswordHistoryItem {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const item = value as Record<string, unknown>
  return typeof item.id === 'string' && item.id.length > 0
    && typeof item.value === 'string' && item.value.length > 0
    && typeof item.generatedAt === 'string' && Number.isFinite(Date.parse(item.generatedAt))
    && (item.entryTitle === undefined || typeof item.entryTitle === 'string')
    && (item.entryUrl === undefined || typeof item.entryUrl === 'string')
}

export function generatedPasswordHistoryFromSettings(settings: VaultSettings | undefined, now = new Date()): GeneratedPasswordHistoryItem[] {
  const value = settings?.generatedPasswordHistory
  if (!Array.isArray(value)) return []
  const cutoff = now.getTime() - RETENTION_MS
  // A time ahead of this clock stays: it comes from another device, and the next save would erase it for good.
  return value.filter(validItem)
    .filter((item) => Date.parse(item.generatedAt) >= cutoff)
    .sort((left, right) => right.generatedAt.localeCompare(left.generatedAt) || right.id.localeCompare(left.id))
    .slice(0, GENERATED_PASSWORD_HISTORY_LIMIT)
    .map((item) => ({ ...item }))
}

export function generatedPasswordHistorySettings(items: readonly GeneratedPasswordHistoryItem[]): VaultSettings {
  return { generatedPasswordHistory: items.map((item) => ({ ...item })) }
}

export function appendGeneratedPasswordHistory(
  settings: VaultSettings | undefined,
  item: GeneratedPasswordHistoryItem,
  now = new Date(),
): GeneratedPasswordHistoryItem[] {
  return generatedPasswordHistoryFromSettings(
    generatedPasswordHistorySettings([item, ...generatedPasswordHistoryFromSettings(settings, now)]),
    now,
  )
}
