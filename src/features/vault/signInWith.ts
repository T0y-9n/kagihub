import type { SignInProvider, SignInWith, SpaceKind, VaultEntry } from './types'
import { t, tKey } from '../../i18n/translate'

export const SIGN_IN_PROVIDERS: ReadonlyArray<readonly [SignInProvider, string]> = [
  ['google', 'Google'], ['apple', 'Apple'], ['microsoft', 'Microsoft'], ['github', 'GitHub'],
  ['facebook', 'Facebook'], ['line', 'LINE'], ['x', 'X'], ['yahoo-japan', 'Yahoo! JAPAN'], ['other', tKey('その他')],
]

const providerLabels = new Map<SignInProvider, string>(SIGN_IN_PROVIDERS)

export function signInProviderLabel(provider: SignInProvider): string {
  const label = providerLabels.get(provider)
  return label ? t(label) : t('その他')
}

export function normalizeSignInWith(value: unknown): SignInWith | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined
  const candidate = value as Partial<SignInWith>
  if (!providerLabels.has(candidate.provider as SignInProvider)) return undefined
  const accountEntryId = typeof candidate.accountEntryId === 'string' ? candidate.accountEntryId.trim() : ''
  const accountLabel = typeof candidate.accountLabel === 'string' ? candidate.accountLabel.trim().slice(0, 200) : ''
  return {
    provider: candidate.provider as SignInProvider,
    ...(accountEntryId ? { accountEntryId } : {}),
    ...(accountLabel ? { accountLabel } : {}),
  }
}

export function validatedSignInWith(
  entries: readonly VaultEntry[],
  source: Pick<VaultEntry, 'id' | 'space' | 'signInWith'> | undefined,
  requested: SignInWith | undefined,
  nextSpace: SpaceKind,
): SignInWith | undefined {
  const normalized = normalizeSignInWith(requested)
  if (!normalized) return undefined
  const target = normalized.accountEntryId
    ? entries.find((entry) => entry.id === normalized.accountEntryId && entry.space === nextSpace && entry.kind === 'login' && entry.id !== source?.id)
    : undefined
  const missingStoredTarget = normalized.accountEntryId && source?.space === nextSpace
    && source.signInWith?.accountEntryId === normalized.accountEntryId
    && !entries.some((entry) => entry.id === normalized.accountEntryId)
  return {
    provider: normalized.provider,
    ...(target || missingStoredTarget ? { accountEntryId: normalized.accountEntryId } : {}),
    ...(normalized.accountLabel ? { accountLabel: normalized.accountLabel } : {}),
  }
}

export type SignInAccountDisplay =
  | { label: string; state: 'linked'; entryId: string }
  | { label: string; state: 'deleted' | 'written' | 'unspecified' }

export function signInAccountDisplay(entry: VaultEntry, entries: readonly VaultEntry[]): SignInAccountDisplay {
  const method = normalizeSignInWith(entry.signInWith)
  if (!method) return { label: t('アカウント未指定'), state: 'unspecified' }
  if (method.accountEntryId) {
    const target = entries.find((candidate) => candidate.id === method.accountEntryId && candidate.space === entry.space)
    return target ? { label: target.title, state: 'linked', entryId: target.id } : { label: t('削除された項目'), state: 'deleted' }
  }
  return method.accountLabel ? { label: method.accountLabel, state: 'written' } : { label: t('アカウント未指定'), state: 'unspecified' }
}

export function signInSitesFor(entries: readonly VaultEntry[], account: VaultEntry): VaultEntry[] {
  return entries.filter((entry) => !entry.archived && entry.kind === 'login' && entry.space === account.space
    && entry.id !== account.id && entry.signInWith?.accountEntryId === account.id)
}
