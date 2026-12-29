import type { VaultEntry } from './types'
import { t } from '../../i18n/translate.ts'

export interface PasswordCaptureCandidate {
  id: string
  origin: string
  tabId: number
  documentId: string
  username: string
  password: string
  passwordKind: 'current' | 'new'
  capturedAt: number
  expiresAt: number
}

export type PasswordCaptureClassification =
  | { kind: 'same-credential'; entryId: string; siteAlreadyRegistered: true }
  | { kind: 'password-changed'; entryId: string; siteAlreadyRegistered: true }
  | { kind: 'ambiguous'; entryIds: string[]; siteAlreadyRegistered: true }
  | { kind: 'new-account'; siteAlreadyRegistered: true }
  | { kind: 'new-site'; siteAlreadyRegistered: false }
  | { kind: 'expired' }
  | { kind: 'invalid' }

export type PasswordCaptureDecision =
  | { kind: 'mark-used'; entryId: string; siteAccepted: true }
  | { kind: 'replace-password'; entryId: string; siteAccepted: true }
  | { kind: 'create'; title: string; space: VaultEntry['space']; parentId?: string | null; siteAccepted: true }

const MAX_CAPTURE_LIFETIME_MS = 10 * 60 * 1000
const MAX_PASSWORD_LENGTH = 10_000

export function preparePasswordCaptureLossNoticeAcknowledgement(
  displayed: { id: string; sessionId: string; vaultBinding: string } | null,
  current: { id: string; sessionId: string; vaultBinding: string } | null,
  activeSessionId: string | null,
  activeVaultBinding: string | null,
): { sessionId: string; vaultBinding: string; noticeId: string } | null {
  if (!displayed || !current || !activeSessionId || !activeVaultBinding ||
    displayed.id !== current.id || displayed.sessionId !== current.sessionId || displayed.vaultBinding !== current.vaultBinding ||
    displayed.sessionId !== activeSessionId || displayed.vaultBinding !== activeVaultBinding) return null
  return { sessionId: displayed.sessionId, vaultBinding: displayed.vaultBinding, noticeId: displayed.id }
}

export type PasswordCaptureLossNoticeAckFailureOutcome =
  | { kind: 'acknowledged' }
  | { kind: 'still-pending' }
  | { kind: 'replaced'; notice: { id: string; vaultBinding: string; discardedCount: number; lostLockedCount: number } }

export function passwordCaptureLossNoticeAckFailureOutcome(
  attemptedNoticeId: string,
  latest: { id: string; vaultBinding: string; discardedCount: number; lostLockedCount: number } | null,
): PasswordCaptureLossNoticeAckFailureOutcome {
  if (!latest) return { kind: 'acknowledged' }
  if (latest.id === attemptedNoticeId) return { kind: 'still-pending' }
  return { kind: 'replaced', notice: latest }
}

export function passwordCaptureRestartLossNotice(discardedCount: number, lostLockedCount: number): string | null {
  if (![discardedCount, lostLockedCount].every(count => Number.isSafeInteger(count) && count >= 0)) return null
  const details: string[] = []
  if (discardedCount > 0) details.push(t('前の確認セッションの候補 {discardedCount} 件は、金庫へ保存済みか確認できません。金庫の登録状態をご確認ください。', { discardedCount }))
  if (lostLockedCount > 0) details.push(t('施錠中の保存候補 {lostLockedCount} 件は期限切れ、サイト許可の取消、送信元・タブの変更、または拡張の再起動で復元できず、金庫には保存されていません。必要ならサイトで再度ログインしてください。', { lostLockedCount }))
  return details.length ? details.join(' ') : null
}

function normalizedOrigin(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 2048) return null
  try {
    const url = new URL(value)
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) return null
    return url.origin === value ? url.origin : null
  } catch {
    return null
  }
}

function parseCandidate(value: unknown, now: number): PasswordCaptureCandidate | 'expired' | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  const candidate = value as Record<string, unknown>
  const origin = normalizedOrigin(candidate.origin)
  if (!origin || typeof candidate.id !== 'string' || candidate.id.length < 1 || candidate.id.length > 128 ||
    !Number.isSafeInteger(candidate.tabId) || (candidate.tabId as number) < 0 ||
    typeof candidate.documentId !== 'string' || candidate.documentId.length < 1 || candidate.documentId.length > 256 ||
    typeof candidate.username !== 'string' || candidate.username.length > 512 ||
    typeof candidate.password !== 'string' || candidate.password.length < 1 || candidate.password.length > MAX_PASSWORD_LENGTH ||
    (candidate.passwordKind !== 'current' && candidate.passwordKind !== 'new') ||
    !Number.isFinite(candidate.capturedAt) || !Number.isFinite(candidate.expiresAt)) return null

  const capturedAt = candidate.capturedAt as number
  const expiresAt = candidate.expiresAt as number
  if (expiresAt <= now) return 'expired'
  if (capturedAt > now + 5_000 || capturedAt <= 0 || expiresAt <= capturedAt ||
    expiresAt - capturedAt > MAX_CAPTURE_LIFETIME_MS) return null

  return {
    id: candidate.id,
    origin,
    tabId: candidate.tabId as number,
    documentId: candidate.documentId,
    username: candidate.username,
    password: candidate.password,
    passwordKind: candidate.passwordKind,
    capturedAt,
    expiresAt,
  }
}

function entryMatchesOrigin(entry: VaultEntry, origin: string): boolean {
  if (entry.kind !== 'login') return false
  const urls = [entry.url, ...(entry.urlRules ?? []).map((rule) => rule.url)]
  return urls.some((value) => {
    if (typeof value !== 'string' || value.length > 2048) return false
    try {
      const url = new URL(value)
      return url.protocol === 'https:' && !url.username && !url.password && url.origin === origin
    } catch {
      return false
    }
  })
}

function fieldValue(entry: VaultEntry, purpose: 'username' | 'email' | 'password'): string {
  return entry.fields.find((field) => field.purpose === purpose)?.value ?? ''
}

async function credentialDigest(value: string, purpose: 'username' | 'password'): Promise<Uint8Array> {
  const bytes = new TextEncoder().encode(`key-vault-capture:${purpose}:v1\0${value}`)
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
}

function digestEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  let difference = 0
  for (let index = 0; index < left.length; index += 1) difference |= left[index]! ^ right[index]!
  return difference === 0
}

async function matches(value: string, expected: string, purpose: 'username' | 'password'): Promise<boolean> {
  const [actualDigest, expectedDigest] = await Promise.all([
    credentialDigest(value, purpose), credentialDigest(expected, purpose),
  ])
  return digestEqual(actualDigest, expectedDigest)
}

async function accountMatches(entry: VaultEntry, username: string): Promise<boolean> {
  if (!username) return false
  const usernameValue = fieldValue(entry, 'username')
  const emailValue = fieldValue(entry, 'email')
  return (usernameValue !== '' && await matches(username, usernameValue, 'username')) ||
    (emailValue !== '' && await matches(username, emailValue, 'username'))
}

export async function classifyPasswordCapture(
  value: unknown,
  entries: readonly VaultEntry[],
  now = Date.now(),
): Promise<PasswordCaptureClassification> {
  const candidate = parseCandidate(value, now)
  if (candidate === 'expired') return { kind: 'expired' }
  if (!candidate) return { kind: 'invalid' }

  const siteEntries = entries.filter((entry) => entryMatchesOrigin(entry, candidate.origin))
  if (siteEntries.length === 0) return { kind: 'new-site', siteAlreadyRegistered: false }

  const accountEntries = candidate.username
    ? await Promise.all(siteEntries.map(async (entry) => ({ entry, matches: await accountMatches(entry, candidate.username) })))
      .then((results) => results.filter((result) => result.matches).map((result) => result.entry))
    : siteEntries
  if (accountEntries.length === 0) return { kind: 'new-account', siteAlreadyRegistered: true }
  if (accountEntries.length > 1) {
    return { kind: 'ambiguous', entryIds: accountEntries.map((entry) => entry.id).sort(), siteAlreadyRegistered: true }
  }

  const matched = accountEntries[0]!
  if (await matches(fieldValue(matched, 'password'), candidate.password, 'password')) {
    return { kind: 'same-credential', entryId: matched.id, siteAlreadyRegistered: true }
  }
  return { kind: 'password-changed', entryId: matched.id, siteAlreadyRegistered: true }
}

export async function applyPasswordCapture(
  entries: readonly VaultEntry[],
  value: unknown,
  decision: PasswordCaptureDecision,
  now = Date.now(),
): Promise<VaultEntry[] | null> {
  if (!decision || decision.siteAccepted !== true) return null
  const candidate = parseCandidate(value, now)
  if (!candidate || candidate === 'expired') return null
  const usedAt = new Date(now).toISOString()

  if (decision.kind === 'create') {
    const classification = await classifyPasswordCapture(candidate, entries, now)
    if (classification.kind !== 'new-site' && classification.kind !== 'new-account') return null
    const title = decision.title.trim()
    if (!title || title.length > 200) return null
    const parentId = decision.parentId ?? null
    if (parentId !== null && !entries.some((entry) =>
      entry.id === parentId && entry.kind === 'group' && entry.space === decision.space)) return null
    const id = crypto.randomUUID()
    const created: VaultEntry = {
      id, parentId, kind: 'login', title, description: '', environment: 'cloud', ownerLabel: '',
      url: candidate.origin,
      fields: [
        { id: crypto.randomUUID(), label: /* i18n-data */ 'ログインID', purpose: 'username', value: candidate.username, sensitive: false, autofill: true },
        { id: crypto.randomUUID(), label: /* i18n-data */ 'パスワード', purpose: 'password', value: candidate.password, sensitive: true, autofill: true },
      ],
      tags: [], favorite: false, updatedAt: usedAt, lastUsedAt: usedAt, space: decision.space,
    }
    return [...entries, created]
  }

  const existing = entries.find((entry) => entry.id === decision.entryId)
  if (!existing || !entryMatchesOrigin(existing, candidate.origin)) return null
  const sameAccount = candidate.username ? await accountMatches(existing, candidate.username) : false
  const existingPassword = fieldValue(existing, 'password')
  const samePassword = await matches(existingPassword, candidate.password, 'password')

  if (decision.kind === 'mark-used') {
    if (!sameAccount || !samePassword) return null
    return entries.map((entry) => entry.id === existing.id ? { ...entry, lastUsedAt: usedAt } : entry)
  }

  if (!sameAccount || samePassword) return null
  const passwordField = existing.fields.find((field) => field.purpose === 'password')
  const fields = passwordField
    ? existing.fields.map((field) => field.id === passwordField.id ? { ...field, value: candidate.password } : { ...field })
    : [...existing.fields, { id: crypto.randomUUID(), label: /* i18n-data */ 'パスワード', purpose: 'password' as const, value: candidate.password, sensitive: true, autofill: true }]
  return entries.map((entry) => entry.id === existing.id
    ? { ...entry, fields, updatedAt: usedAt, passwordChangedAt: usedAt, lastUsedAt: usedAt }
    : entry)
}
