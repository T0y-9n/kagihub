import { Channel, invoke, isTauri } from '@tauri-apps/api/core'

import { isReadableSignatureMessage } from '../../broker/src/app-signature'
import { sha256Hex, utf8 } from '../core/encoding'
import { grantIsLive, type AppAccessRecords, type AppGrant } from '../features/appGrants/appGrants'
import { installHostFingerprint, installHostPinHeads, isInstallHostPublicKey, serverInstallSuccessNotice, type InstallHostPin } from '../features/appGrants/installHostPins'
import type { InstallClientKey } from '../features/appGrants/installClientKeys'
import type { AppSignature } from '../features/security/appSignature'
import { importOpenSshPrivateKey, signSshData } from '../features/ssh/opensshKey'
import { displayPath, entryField, type VaultEntry } from '../features/vault/types'
import { resolveUsableEntryReferences, type FieldReferenceOptions } from '../features/vault/fieldReferences'
import { parsePlacementLabel, SERVER_INSTALL_DEST_RE } from '../features/vault/serverInstallDest'
import { getLocale, t, tKey } from '../i18n/translate.ts'

interface PendingHandoff {
  handoffId: string
  appId: string
  displayName: string
  requestId: string
  purpose: 'app_unlock' | 'site_login' | 'mail_account' | 'mail_account_provision' | 'server_secret_install' | 'vault_cli_list' | 'vault_cli_get' | 'app_signature'
  /** app_signature only: the text to show and sign. */
  message?: string
  appIdentity?: Record<string, unknown> | null
  expiresAt: number
  match: { email?: string; hosts?: string[]; profileHint?: string; fieldHints?: string[] }
  apiMatch?: { email: string; hosts: string[] } | null
  target?: { dest: string }
  installRequester?: { appId: string | null; identity: Record<string, unknown> | null }
  hostKeyVersion?: number
}

interface HostKey {
  publicKey: string
  fingerprint: string
}

interface HostPlan extends HostKey {
  mode: 'pinned' | 'migrate' | 'approve' | 'replace'
  heads: string[]
  previousFingerprints: string[]
  dedicatedKeyRequired: boolean
}

const installFailureNotices: Record<string, string> = {
  HOST_KEY_CHANGED: tKey('SSH ホスト鍵が変わったため、配置を中止しました。指紋を確認して依頼を出し直してください。'),
  HOST_KEY_REQUIRED: tKey('固定した SSH ホスト鍵が必要です。鍵ハブを更新し、配置を依頼し直してください。'),
  HOST_KEY_UNKNOWN: tKey('SSH ホスト鍵を確認できなかったため、配置を中止しました。'),
  HOST_KEY_REVOKED: tKey('既知ホスト一覧でこの配置先の鍵が失効しているため、配置を中止しました。'),
  SSH_AUTH_FAILED: tKey('配置先への SSH 認証に失敗しました。'),
  SSH_UNREACHABLE: tKey('配置先へ SSH で接続できませんでした。'),
  SSH_IDENTITY_NOT_CONFIGURED: tKey('この配置先の SSH 認証鍵が設定されていません。'),
}

function readHostKeys(value: unknown): HostKey[] {
  if (!Array.isArray(value)) return []
  return value.filter((key): key is HostKey => key && isInstallHostPublicKey(key.publicKey) &&
    typeof key.fingerprint === 'string' && /^SHA256:[A-Za-z0-9+/]{43}$/u.test(key.fingerprint))
}

function sameHeads(left: readonly string[], right: readonly string[]) {
  return left.length === right.length && left.every((id, index) => id === right[index])
}

interface HandoffCredential {
  id: string
  entryId?: string
  title: string
  path: string
  username: string
  password: string
  selectionKey?: string
  provisionRole?: 'mailbox' | 'api'
  siteOrigin?: string
  serverSecretValue?: string
  serverSecretFieldLabel?: string
  targetDest?: string
  space?: VaultEntry['space']
}

function entryHosts(entry: VaultEntry): Set<string> {
  const values = [entry.url, ...(entry.urlRules ?? []).map((rule) => rule.url)]
  const hosts = new Set<string>()
  for (const value of values) {
    try {
      const parsed = new URL(value)
      if (parsed.protocol === 'https:') hosts.add(parsed.hostname.toLowerCase())
    } catch { /* Invalid URLs are not login candidates. */ }
  }
  return hosts
}

export function siteLoginCandidates(entries: VaultEntry[], handoff: PendingHandoff, canUseReference?: FieldReferenceOptions['canUse']) {
  entries = resolveUsableEntryReferences(entries, { canUse: canUseReference })
  const requestedHosts = new Set((handoff.match.hosts ?? []).map(normalized).filter(Boolean))
  const requestedEmail = normalized(handoff.match.email)
  const profile = normalized(handoff.match.profileHint)
  const candidates = entries.flatMap((entry) => {
    if (entry.kind !== 'login' || entry.archived || requestedHosts.size === 0) return []
    const hosts = entryHosts(entry)
    if (![...requestedHosts].some((host) => hosts.has(host))) return []
    const username = entryField(entry, 'username') || entryField(entry, 'email')
    const password = entry.fields.find((field) => field.purpose === 'password' && field.autofill && field.value !== '')?.value ?? ''
    if (password === '' || (requestedEmail !== '' && normalized(username) !== requestedEmail)) return []
    const inSpace = entries.filter((item) => item.space === entry.space)
    const structuralPath = displayPath(inSpace, entry.id)
    const entryPath = [entry.space === 'shared' ? /* i18n-data */ '共有' : /* i18n-data */ '個人', entry.ownerLabel, structuralPath]
      .map((segment) => segment.trim()).filter(Boolean).join(' / ')
    const hints = [entry.title, entry.ownerLabel, entryPath, ...entry.tags].map(normalized).filter(Boolean)
    const profileMatch = profile !== '' && hints.some((hint) => profileMatches(profile, hint))
    return [{
      credential: {
        id: entry.id,
        // A personal and a shared item can have the same id; the choice has to name the space too.
        selectionKey: JSON.stringify([entry.space, entry.id]),
        space: entry.space,
        title: entry.title,
        path: entryPath,
        username,
        password,
      },
      profileMatch,
    }]
  })
  const scoped = profile !== '' && candidates.some((candidate) => candidate.profileMatch)
    ? candidates.filter((candidate) => candidate.profileMatch)
    : candidates
  return scoped.filter((candidate, index) => scoped.findIndex((other) =>
    other.credential.path === candidate.credential.path &&
    other.credential.username === candidate.credential.username &&
    other.credential.password === candidate.credential.password) === index)
    .sort((left, right) => Number(right.profileMatch) - Number(left.profileMatch) ||
      left.credential.path.localeCompare(right.credential.path, getLocale()))
}

// Mail accounts are often imported without a URL and filed under any group, so the
// address is the identity. Several mailboxes share one mail server, so a host alone
// is used only when the application sends no address at all.
export function mailAccountCandidates(entries: VaultEntry[], handoff: PendingHandoff, canUseReference?: FieldReferenceOptions['canUse']) {
  entries = resolveUsableEntryReferences(entries, { canUse: canUseReference })
  const requestedEmail = normalized(handoff.match.email)
  const requestedHosts = (handoff.match.hosts ?? []).map(normalized).filter(host => host.includes('.'))
  if (requestedEmail === '' && requestedHosts.length === 0) return []
  const candidates = entries.flatMap((entry) => {
    if (entry.kind !== 'login' || entry.archived) return []
    const password = entry.fields.find((field) => field.purpose === 'password' && field.autofill && field.value !== '')?.value ?? ''
    if (password === '') return []
    const username = entryField(entry, 'username') || entryField(entry, 'email')
    if (requestedEmail !== '') {
      const addresses = [entryField(entry, 'username'), entryField(entry, 'email')].map(normalized)
      if (!addresses.includes(requestedEmail)) return []
    } else {
      const hosts = [...entryHosts(entry)]
      if (!hosts.some(host => requestedHosts.includes(host))) return []
    }
    const inSpace = entries.filter((item) => item.space === entry.space)
    const entryPath = [entry.space === 'shared' ? /* i18n-data */ '共有' : /* i18n-data */ '個人', entry.ownerLabel, displayPath(inSpace, entry.id)]
      .map((segment) => segment.trim()).filter(Boolean).join(' / ')
    return [{ credential: { id: entry.id, space: entry.space, selectionKey: JSON.stringify([entry.space, entry.id]), title: entry.title, path: entryPath, username, password } }]
  })
  return candidates.filter((candidate, index) => candidates.findIndex((other) =>
    other.credential.username === candidate.credential.username &&
    other.credential.password === candidate.credential.password) === index)
    .sort((left, right) => left.credential.path.localeCompare(right.credential.path, getLocale()))
}

export function serverInstallCandidates(entries: VaultEntry[], handoff: PendingHandoff, canUseReference?: FieldReferenceOptions['canUse']): Array<{ credential: HandoffCredential }> {
  entries = resolveUsableEntryReferences(entries, { canUse: canUseReference })
  if (handoff.purpose !== 'server_secret_install' || !handoff.target || !SERVER_INSTALL_DEST_RE.test(handoff.target.dest)) return []
  const destination = handoff.target.dest.normalize('NFKC')
  const profileHint = normalized(handoff.match.profileHint)
  return entries.flatMap((entry) => {
    if (entry.archived) return []
    const inSpace = entries.filter((item) => item.space === entry.space)
    const entryPath = [entry.space === 'shared' ? /* i18n-data */ '共有' : /* i18n-data */ '個人', entry.ownerLabel, displayPath(inSpace, entry.id)]
      .map((segment) => segment.trim()).filter(Boolean).join(' / ')
    if (profileHint !== '' && ![entry.title, entry.ownerLabel, entryPath, ...entry.tags].some((hint) => normalized(hint) === profileHint)) return []
    const placementFields = entry.fields.filter((field) => !field.sensitive && field.value.normalize('NFKC') === destination)
    const matches = placementFields.flatMap((placement) => {
      const secretLabel = parsePlacementLabel(placement.label)
      if (secretLabel === null) return []
      const namedFields = entry.fields.filter((field) => field.label.normalize('NFKC') === secretLabel.normalize('NFKC'))
      if (namedFields.length !== 1) return []
      const secret = namedFields[0]!
      if (secret.purpose === 'otp-secret' || secret.value === '') return []
      return [{
        credential: {
          id: `${entry.id}:${secret.id}`,
          entryId: entry.id,
          selectionKey: JSON.stringify([entry.space, entry.id, secret.id]),
          title: entry.title,
          path: `${entryPath} / ${secret.label}`,
          username: '',
          password: '',
          serverSecretValue: secret.value,
          serverSecretFieldLabel: secret.label,
          targetDest: destination,
          space: entry.space,
        },
      }]
    })
    return matches
  }).sort((left, right) => left.credential.path.localeCompare(right.credential.path, getLocale()))
}

const providerOrigin = 'https://api.xserver.ne.jp'

function primaryHttpsOrigin(value: string): string {
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && !url.username && !url.password ? url.origin : ''
  } catch { return '' }
}

function mailProvisionCandidates(entries: VaultEntry[], handoff: PendingHandoff): Array<{ credential: HandoffCredential }> {
  const address = handoff.match.email!.trim().toLowerCase()
  const apiMatcher = handoff.apiMatch
  return entries.flatMap((entry) => {
    if (entry.kind !== 'login' || entry.archived) return []
    const password = entry.fields.find(field => field.purpose === 'password' && field.autofill)?.value
    if (!password) return []
    const siteOrigin = primaryHttpsOrigin(entry.url)
    const provider = siteOrigin === providerOrigin
    const login = entryField(entry, 'username')
    const email = entryField(entry, 'email')
    if (provider) {
      if (apiMatcher && (!apiMatcher.hosts.includes('api.xserver.ne.jp') ||
        (apiMatcher.email && apiMatcher.email.toLowerCase() !== login.toLowerCase()))) return []
    } else if (![login, email].some(value => value.trim().toLowerCase() === address)) return []
    const role: HandoffCredential['provisionRole'] = provider ? 'api' : 'mailbox'
    const inSpace = entries.filter(item => item.space === entry.space)
    const path = [entry.space === 'shared' ? /* i18n-data */ '共有' : /* i18n-data */ '個人', entry.ownerLabel, displayPath(inSpace, entry.id)]
      .map(segment => segment.trim()).filter(Boolean).join(' / ')
    return [{ credential: { id: entry.id, space: entry.space, selectionKey: JSON.stringify([entry.space, entry.id, role]),
      provisionRole: role, title: entry.title, path, password, username: provider ? login : login || email, siteOrigin } }]
  })
}

function candidatesFor(entries: VaultEntry[], handoff: PendingHandoff, canUseReference?: FieldReferenceOptions['canUse']): Array<{ credential: HandoffCredential }> {
  // One choice that stands for "sign this text". It names no vault item, so nothing in the vault is looked up.
  if (handoff.purpose === 'app_signature') {
    return [{ credential: { id: 'app-signature', title: t('アプリの署名'), path: '', username: '', password: '' } }]
  }
  entries = resolveUsableEntryReferences(entries, { canUse: canUseReference })
  if (handoff.purpose === 'vault_cli_list') {
    const clean = (value: string) => value.replace(/[\t\r\n]/gu, ' ')
    const output = entries.filter((entry) => entry.kind === 'login' && !entry.archived).map((entry) => [
      clean(entry.title), clean(entryField(entry, 'username') || entryField(entry, 'email')), clean(entry.url),
    ].join('\t')).join('\n')
    return [{ credential: { id: 'vault-cli-list', title: t('CLI 一覧'), path: t('解錠中の金庫'), username: output, password: '-' } }]
  }
  if (handoff.purpose === 'vault_cli_get') {
    const query = normalized(handoff.match.profileHint)
    const field = normalized(handoff.match.fieldHints?.[0])
    if (!query || !field) return []
    return entries.filter((entry) => entry.kind === 'login' && !entry.archived &&
      (normalized(entry.id) === query || normalized(entry.title) === query)).flatMap((entry) => {
      const purposes = field === 'totp' ? new Set(['otp-secret'])
        : field === 'notes' ? new Set(['note', 'note-body', 'text']) : new Set([field])
      const selected = entry.fields.find((candidate) => purposes.has(normalized(candidate.purpose)) || normalized(candidate.label) === field)
      if (!selected) return []
      const path = [entry.space === 'shared' ? /* i18n-data */ '共有' : /* i18n-data */ '個人', entry.ownerLabel,
        displayPath(entries.filter((item) => item.space === entry.space), entry.id)]
        .map((segment) => segment.trim()).filter(Boolean).join(' / ')
      return [{ credential: { id: entry.id, space: entry.space, selectionKey: JSON.stringify([entry.space, entry.id]), title: entry.title,
        path, username: selected.label, password: selected.value } }]
    })
  }
  if (handoff.purpose === 'site_login') return siteLoginCandidates(entries, handoff, canUseReference)
  if (handoff.purpose === 'mail_account_provision') return mailProvisionCandidates(entries, handoff)
  if (handoff.purpose === 'mail_account') return mailAccountCandidates(entries, handoff, canUseReference)
  if (handoff.purpose === 'server_secret_install') return serverInstallCandidates(entries, handoff, canUseReference)
  return appUnlockCandidates(entries, handoff, canUseReference)
}

export type AppHandoffFailureStage = 'pending' | 'candidate-report' | 'delivery' | 'processing'

const failureStageLabels: Record<AppHandoffFailureStage, string> = {
  pending: tKey('依頼の取得'),
  'candidate-report': tKey('候補件数の報告'),
  delivery: tKey('資格情報の受け渡し'),
  processing: tKey('依頼の処理'),
}

function appHandoffFailureCode(stage: AppHandoffFailureStage, error: unknown): string {
  const detail = typeof error === 'string' ? error : error instanceof Error ? error.message : ''
  const nativeCode = detail.match(/\b(APP_HANDOFF_[A-Z0-9_]{3,80})\b/u)?.[1]
  if (nativeCode) return nativeCode
  const status = detail.match(/\b([45]\d\d)\b/u)?.[1]
  const stageCode = stage.toUpperCase().replace(/-/gu, '_')
  return status ? `APP_HANDOFF_${stageCode}_HTTP_${status}` : `APP_HANDOFF_${stageCode}_FAILED`
}

/** One request that keeps failing must not hold up the ones behind it. */
export async function runEachHandoff<T>(items: readonly T[], run: (item: T) => Promise<void>, onFailure: (error: unknown) => void): Promise<void> {
  for (const item of items) {
    try { await run(item) } catch (error) { onFailure(error) }
  }
}

/** One history line per vault item that left; an item without a space is a list, not an item. */
export function deliveryLogs(
  items: readonly HandoffCredential[], delivery: { at: string; appId: string; appLabel: string; auto: boolean },
): AppAccessRecords['logs'] {
  return items.flatMap((item) => item.space ? [{ id: crypto.randomUUID(), deviceId: '', ...delivery,
    entryId: item.entryId ?? item.id, entrySpace: item.space, entryPath: item.path, result: 'DELIVERED' as const }] : [])
}

export function createAppHandoffFailureReporter(
  onNotice?: (message: string) => void,
  writeDeveloperRecord: (stage: AppHandoffFailureStage, code: string) => void = (stage, code) => {
    console.error('[KagiHub] desktop app handoff failed', { stage, code })
  },
) {
  const reportedCodes = new Set<string>()
  return (stage: AppHandoffFailureStage, error: unknown) => {
    const code = appHandoffFailureCode(stage, error)
    if (reportedCodes.has(code)) return
    reportedCodes.add(code)
    writeDeveloperRecord(stage, code)
    if (code === 'APP_HANDOFF_DELIVERY_PROTOCOL_INVALID') {
      onNotice?.(t('受け渡し方式が一致しません。鍵ハブと連携先のアプリを更新してから、依頼を出し直してください。'))
      return
    }
    onNotice?.(code.startsWith('APP_HANDOFF_RESULT_REPORT_')
      ? t('アプリへ資格情報を渡した可能性がありますが、受領結果を確認できませんでした（{code}）。再試行前に要求側の状態を確認してください。', { code })
      : t('アプリ連携の{value}に失敗しました（{code}）。', { value: t(failureStageLabels[stage]), code }))
  }
}

function sameCandidateSnapshot(
  previous: Array<{ credential: HandoffCredential }>,
  current: Array<{ credential: HandoffCredential }>,
): boolean {
  return previous.length === current.length && previous.every(({ credential }, index) => {
    const updated = current[index]?.credential
    return updated !== undefined && credential.id === updated.id && credential.selectionKey === updated.selectionKey &&
      credential.serverSecretValue === updated.serverSecretValue && credential.serverSecretFieldLabel === updated.serverSecretFieldLabel &&
      credential.siteOrigin === updated.siteOrigin && credential.targetDest === updated.targetDest && credential.title === updated.title &&
      credential.path === updated.path && credential.username === updated.username && credential.password === updated.password
  })
}

export function resolveHandoffSelection(
  handoff: PendingHandoff, displayed: Array<{ credential: HandoffCredential }>,
  current: Array<{ credential: HandoffCredential }>, credentialId: string, apiId?: string,
) {
  if (!sameCandidateSnapshot(displayed, current)) return { state: 'changed' } as const
  const selected = current.find(({ credential }) => (credential.selectionKey ?? credential.id) === credentialId)?.credential
  if (!selected) return { state: 'missing' } as const
  if (handoff.purpose !== 'mail_account_provision') return { state: 'ready', selected } as const
  const api = current.find(({ credential }) => credential.provisionRole === 'api' && credential.selectionKey === apiId)?.credential
  if (!api || selected.provisionRole !== 'mailbox') return { state: 'missing' } as const
  return { state: 'ready', selected, api } as const
}

export function credentialDeliveryArguments(handoff: PendingHandoff, selected: HandoffCredential, api?: HandoffCredential) {
  if (handoff.purpose === 'app_signature') throw new Error('APP_SIGNATURE_HAS_NO_CREDENTIAL')
  return {
    appId: handoff.appId, handoffId: handoff.handoffId, requestId: handoff.requestId,
    username: selected.username, password: selected.password,
    ...(api ? { provision: { apiKey: api.password, ...(api.username.trim() ? { serverName: api.username.trim() } : {}),
      siteOrigin: selected.siteOrigin ?? '' } } : {}),
  }
}

export function candidatesForPending(entries: VaultEntry[], raw: unknown, canUseReference?: FieldReferenceOptions['canUse']) {
  if (!validPending(raw)) return null
  return { handoff: raw, candidates: candidatesFor(entries, raw, canUseReference) }
}

export interface DesktopAppHandoffPump {
  stop(): void
  isBusy(): boolean
  /** Refuses a waiting request, so the app hears it and the window does not come back. */
  decline(appId: string, handoffId: string): Promise<void>
  select(handoffId: string, credentialId: string, selectionId: string, apiId?: string): Promise<boolean | 'approval-cancelled' | 'install-failed'>
}

export interface AppHandoffSelection {
  handoffId: string
  selectionId: string
  displayName: string
  expiresAt: number
  changedAfterDisplay: boolean
  remembersApproval?: boolean
  changedExecutable?: { before: string; now: string }
  /** Set for an app_signature request: who asks, and the whole text that will be signed. */
  signature?: { appId: string; message: string; executable: string | null }
  destination?: string
  dedicatedInstallKey?: boolean
  installHost?: { fingerprint: string; changed: boolean; previouslyPinned: boolean; previousFingerprints: string[] }
  candidates: Array<{ id: string; title: string; path: string }>
  apiCandidates?: Array<{ id: string; title: string; path: string }>
}

export function publicHandoffChoices(handoff: PendingHandoff, candidates: Array<{ credential: HandoffCredential }>) {
  return {
    candidates: candidates.filter(({ credential }) => credential.provisionRole !== 'api').map(publicCandidate),
    ...(handoff.purpose === 'mail_account_provision'
      ? { apiCandidates: candidates.filter(({ credential }) => credential.provisionRole === 'api').map(publicCandidate) }
      : {}),
  }
}

function publicCandidate({ credential }: { credential: HandoffCredential }) {
  return { id: credential.selectionKey ?? credential.id, title: credential.title, path: credential.path }
}

function normalized(value: unknown): string {
  return typeof value === 'string' ? value.normalize('NFKC').trim().toLowerCase() : ''
}

export function requiresHumanApproval(handoff: Pick<PendingHandoff, 'appIdentity'>): boolean {
  return observedAppIdentity(handoff.appIdentity) === null
}

/** What the signature window shows. The app writes its own name, so a name that could mislead gives way to the paired id. */
export function signatureRequest(handoff: Pick<PendingHandoff, 'appId' | 'displayName' | 'appIdentity' | 'message'>) {
  return {
    displayName: isReadableSignatureMessage(handoff.displayName) && !/[\t\n]/u.test(handoff.displayName) ? handoff.displayName : handoff.appId,
    signature: { appId: handoff.appId, message: handoff.message!, executable: observedAppIdentity(handoff.appIdentity)?.path ?? null },
  }
}

function observedAppIdentity(identity: PendingHandoff['appIdentity']) {
  if (!identity || typeof identity.path !== 'string' || !identity.path || identity.path.length > 4096 ||
    typeof identity.sha256 !== 'string' || !/^[0-9a-f]{64}$/u.test(identity.sha256)) return null
  return { path: identity.path, sha256: identity.sha256 }
}

function usesItemGrant(purpose: PendingHandoff['purpose']): boolean {
  return purpose === 'app_unlock' || purpose === 'site_login' || purpose === 'mail_account'
}

function normalizeBinaryPath(path: string): string {
  return path.replaceAll('\\', '/').toLowerCase()
}

function installRequester(handoff: PendingHandoff) {
  const requester = handoff.installRequester
  if (!requester || (requester.appId !== 'key-vault-cli' && requester.appId !== 'code-rei-adapter-host')) return null
  const identity = observedAppIdentity(requester.identity)
  return identity ? { appId: requester.appId, identity } : null
}

export function acceptsInstallRequest(handoff: Pick<PendingHandoff, 'appId' | 'installRequester'>): boolean {
  return handoff.appId === 'code-rei-server-install' && Boolean(handoff.installRequester)
}

function grantMatchesApp(grant: AppGrant, appId: string, identity: { path: string; sha256: string }): boolean {
  return grant.appId === appId && grant.binarySha256 === identity.sha256 && grant.binaryPath !== null &&
    normalizeBinaryPath(grant.binaryPath) === normalizeBinaryPath(identity.path) && grantIsLive(grant)
}

async function installationBinding(item: HandoffCredential): Promise<NonNullable<AppGrant['installation']> | null> {
  const { targetDest, serverSecretValue, selectionKey } = item
  if (!targetDest || !serverSecretValue || !selectionKey) return null
  const bytes = utf8(JSON.stringify(['key-vault-server-install-v1', selectionKey, targetDest, serverSecretValue]))
  try {
    return { destination: targetDest, valueDigest: await sha256Hex(bytes) }
  } finally {
    bytes.fill(0)
  }
}

export async function approvedInstallation(
  handoff: PendingHandoff, item: HandoffCredential, grants: () => readonly AppGrant[],
): Promise<AppGrant['installation']> {
  const requester = installRequester(handoff)
  if (!requester || !item.space || !item.entryId || handoff.target?.dest !== item.targetDest) return undefined
  const binding = await installationBinding(item)
  if (!binding) return undefined
  return grants().some(grant => grant.purpose === 'server_secret_install' && grant.entrySpace === item.space &&
    grant.entryId === item.entryId && grant.installation?.destination === binding.destination &&
    grant.installation.valueDigest === binding.valueDigest && grantMatchesApp(grant, requester.appId, requester.identity))
    ? binding : undefined
}

export function shouldAutoDeliverHandoff(
  handoff: Pick<PendingHandoff, 'appId' | 'appIdentity' | 'purpose'>,
  candidates: Array<{ credential: HandoffCredential }>,
  grants: readonly AppGrant[],
): boolean {
  if (!usesItemGrant(handoff.purpose) || candidates.length !== 1) return false
  const item = candidates[0]!.credential
  const identity = observedAppIdentity(handoff.appIdentity)
  if (!item.space || !identity) return false
  return grants.some(grant => grant.entryId === (item.entryId ?? item.id) &&
    grant.entrySpace === item.space && grant.purpose === handoff.purpose &&
    grantMatchesApp(grant, handoff.appId, identity))
}

/** The executable a live grant names and the one asking now, when no grant for the shown items names the latter. */
export function changedExecutable(
  handoff: Pick<PendingHandoff, 'appId' | 'appIdentity' | 'purpose' | 'installRequester'>,
  candidates: Array<{ credential: HandoffCredential }>,
  grants: readonly AppGrant[],
): { before: string; now: string } | undefined {
  const isInstall = handoff.purpose === 'server_secret_install'
  const appId = isInstall ? handoff.installRequester?.appId : handoff.appId
  const identity = observedAppIdentity(isInstall ? handoff.installRequester?.identity : handoff.appIdentity)
  if (!appId || !identity) return undefined
  const live = grants.filter(grant => grant.appId === appId && grant.purpose === handoff.purpose && grant.binaryPath && grant.binarySha256 &&
    grantIsLive(grant) && candidates.some(({ credential }) => grant.entryId === (credential.entryId ?? credential.id) && grant.entrySpace === credential.space))
  const previous = live.at(-1)
  if (!previous || live.some(grant => grantMatchesApp(grant, appId, identity))) return undefined
  const shown = (path: string, sha256: string) => `${path} · ${sha256.slice(0, 8)}`
  return { before: shown(previous.binaryPath!, previous.binarySha256!), now: shown(identity.path, identity.sha256) }
}

export function canDeliverHandoff(active: boolean, expiresAt: number, now = Date.now()): boolean {
  return active && Number.isFinite(expiresAt) && expiresAt > now
}

function applicationKey(value: unknown): string {
  return normalized(value).replace(/\p{Dash_Punctuation}/gu, '-').replace(/\s+/gu, '-')
}

const applicationTitleAliases = new Map<string, ReadonlySet<string>>([
  ['mail-thunder', new Set(['mailthunder'])],
])

function applicationMatches(appId: string, hint: string): boolean {
  const registeredKey = applicationKey(appId)
  const hintKey = applicationKey(hint)
  if (!registeredKey || !hintKey) return false
  for (const [aliasOwner, aliases] of applicationTitleAliases) {
    if (aliases.has(hintKey) && aliasOwner !== registeredKey) return false
  }
  return hintKey === registeredKey || applicationTitleAliases.get(registeredKey)?.has(hintKey) === true
}

function profileMatches(profile: string, hint: string): boolean {
  if (profile === '' || hint === '') return false
  if (profile === hint) return true
  return Array.from(profile).length >= 2 && Array.from(hint).length >= 2 &&
    (profile.includes(hint) || hint.includes(profile))
}

function desktopUnlockCredentials(entries: VaultEntry[], fieldHints: string[]) {
  const requestedLabels = new Set(fieldHints.map(normalized).filter(Boolean))
  return entries.flatMap((entry) => {
    if (entry.kind !== 'login' || entry.archived) return []
    const secretFields = entry.fields.filter((field) => {
      if (field.value === '') return false
      if (field.purpose === 'password' || field.purpose === 'secret') return true
      if (field.purpose !== 'text') return false
      const label = normalized(field.label)
      return field.sensitive && requestedLabels.size > 0 && [...requestedLabels]
        .some((requested) => profileMatches(requested, label))
    })
    if (secretFields.length === 0) return []
    const inSpace = entries.filter((item) => item.space === entry.space)
    const structuralPath = displayPath(inSpace, entry.id)
    const entryPath = [entry.space === 'shared' ? /* i18n-data */ '共有' : /* i18n-data */ '個人', entry.ownerLabel, structuralPath]
      .map((segment) => segment.trim()).filter(Boolean).join(' / ')
    const pathSegments = [entry.ownerLabel, ...structuralPath.split(/\s*(?:\/|\\|>|›|»)\s*/u)]
      .map((segment) => segment.trim()).filter(Boolean)
    const nonSecretFieldValues = entry.fields
      .filter((field) => !field.sensitive && field.value !== '')
      .map((field) => field.value)
    const explicitProfileHints = [
      entry.ownerLabel,
      ...entry.fields
        .filter((field) => field.purpose === 'tenant' && !field.sensitive && field.value !== '')
        .map((field) => field.value),
    ].map(normalized).filter(Boolean)
    const entryHints = [
      entry.title,
      entryPath,
      entry.ownerLabel,
      ...pathSegments,
      ...entry.tags,
      ...entry.fields.map((field) => field.label),
      ...nonSecretFieldValues,
    ]
    const profileSearchHints = [
      entry.title,
      entry.ownerLabel,
      ...pathSegments,
      ...entry.tags,
      ...entry.fields.map((field) => field.label),
      ...nonSecretFieldValues,
    ]
    return secretFields.map((field) => ({
      id: `${entry.id}:${field.id}`,
      entryId: entry.id,
      selectionKey: JSON.stringify([entry.space, entry.id, field.id]),
      title: `${entry.title} — ${field.label}`,
      path: `${entryPath} / ${field.label}`,
      username: entryField(entry, 'username') || entryField(entry, 'email'),
      password: field.value,
      space: entry.space,
      fieldHintMatch: requestedLabels.size > 0 && [...requestedLabels]
        .some((requested) => profileMatches(requested, normalized(field.label))),
      explicitProfileHints,
      profileSearchHints,
      searchHints: Array.from(new Set([...entryHints, field.label].map(normalized).filter(Boolean))),
    }))
  })
}

export function appUnlockCandidates(entries: VaultEntry[], handoff: PendingHandoff, canUseReference?: FieldReferenceOptions['canUse']) {
  entries = resolveUsableEntryReferences(entries, { canUse: canUseReference })
  const profile = normalized(handoff.match.profileHint)
  // appId is the stable pairing identity. displayName comes from the registration
  // request and is presentation text; accepting it here lets another paired app
  // label itself "Mail-Thunder" and receive its credentials without matching its id.
  const candidates = desktopUnlockCredentials(entries, handoff.match.fieldHints ?? []).map((credential) => {
    const hints = new Set(credential.searchHints.map(normalized).filter(Boolean))
    const profileMatch = profile === /* i18n-data */ '個人'
      ? credential.space === 'personal'
      : profile !== '' && (credential.explicitProfileHints.length > 0
        ? credential.explicitProfileHints.some((hint) => profile === normalized(hint))
        : credential.profileSearchHints.some((hint) => profileMatches(profile, normalized(hint))))
    const appMatch = [...hints].some((hint) => applicationMatches(handoff.appId, hint))
    return { credential, profileMatch, profileSpecified: credential.explicitProfileHints.length > 0, appMatch }
  }).filter((candidate) => candidate.appMatch)
  const profileScoped = candidates.filter((candidate) => candidate.profileMatch)
  const generic = candidates.filter((candidate) => !candidate.profileSpecified)
  const scoped = profileScoped.length > 0 ? profileScoped : generic
  const deduplicated = scoped.filter((candidate, index) => scoped.findIndex((other) =>
    other.credential.path === candidate.credential.path &&
    other.credential.username === candidate.credential.username &&
    other.credential.password === candidate.credential.password) === index)
  return deduplicated.sort((left, right) =>
    Number(right.profileMatch) - Number(left.profileMatch) ||
    Number(right.credential.fieldHintMatch) - Number(left.credential.fieldHintMatch) ||
    left.credential.path.localeCompare(right.credential.path, getLocale()))
}

export function publicAppUnlockCandidates(entries: VaultEntry[], handoff: PendingHandoff, canUseReference?: FieldReferenceOptions['canUse']) {
  return appUnlockCandidates(entries, handoff, canUseReference).map(({ credential }) => ({
    id: credential.id,
    title: credential.title,
    path: credential.path,
  }))
}

export function validPending(value: unknown): value is PendingHandoff {
  if (!value || typeof value !== 'object') return false
  const item = value as Partial<PendingHandoff>
  const purposeValid = item.purpose === 'app_unlock' || item.purpose === 'site_login' || item.purpose === 'mail_account' || item.purpose === 'server_secret_install' || item.purpose === 'mail_account_provision' || item.purpose === 'vault_cli_list' || item.purpose === 'vault_cli_get' || item.purpose === 'app_signature'
  const messageValid = item.purpose === 'app_signature' ? isReadableSignatureMessage(item.message) : item.message === undefined
  const hostsValid = Array.isArray(item.match?.hosts) && item.match.hosts.every((host) => typeof host === 'string')
  const matchValid = item.purpose === 'app_signature'
    ? hostsValid && item.match!.hosts!.length === 0 && item.match!.email === ''
    : item.purpose === 'app_unlock'
    ? typeof item.match?.profileHint === 'string'
    : item.purpose === 'vault_cli_list' || item.purpose === 'vault_cli_get'
      ? typeof item.match?.profileHint === 'string' && Array.isArray(item.match.hosts) && item.match.hosts.length === 0 && item.match.email === '' &&
        (item.purpose === 'vault_cli_list' || (Array.isArray(item.match.fieldHints) && item.match.fieldHints.length === 1))
    : item.purpose === 'server_secret_install'
      ? (item.match?.profileHint === undefined || typeof item.match.profileHint === 'string') &&
        (item.match?.profileHint?.length ?? 0) <= 512
    : item.purpose === 'mail_account_provision'
      ? hostsValid && typeof item.match?.email === 'string' && item.match.email.trim() !== '' &&
        (item.apiMatch == null || (typeof item.apiMatch.email === 'string' && Array.isArray(item.apiMatch.hosts) &&
          item.apiMatch.hosts.every(host => typeof host === 'string')))
    : item.purpose === 'mail_account'
      ? hostsValid && typeof item.match?.email === 'string' &&
        (item.match.email.trim() !== '' || (item.match.hosts ?? []).some((host) => host.trim() !== ''))
      : hostsValid && (item.match?.hosts ?? []).length > 0
  const targetValid = item.purpose === 'server_secret_install'
    ? item.target !== null && typeof item.target === 'object' && !Array.isArray(item.target) &&
      Object.keys(item.target).length === 1 && typeof item.target.dest === 'string' &&
      SERVER_INSTALL_DEST_RE.test(item.target.dest)
    : item.target === undefined
  return purposeValid && messageValid && targetValid && typeof item.handoffId === 'string' && typeof item.appId === 'string' &&
    typeof item.displayName === 'string' && typeof item.requestId === 'string' && typeof item.expiresAt === 'number' &&
    (item.appIdentity === undefined || item.appIdentity === null || (typeof item.appIdentity === 'object' && !Array.isArray(item.appIdentity))) &&
    Boolean(item.match) && matchValid &&
    (item.match?.fieldHints === undefined || (Array.isArray(item.match.fieldHints) && item.match.fieldHints.every((hint) => typeof hint === 'string')))
}

export function startDesktopAppHandoffPump(options: {
  entries: () => VaultEntry[]
  grants: () => readonly AppGrant[]
  canUseReference?: FieldReferenceOptions['canUse']
  confirmApproval?: (requireHello?: boolean) => Promise<boolean>
  installHostPins?: () => readonly InstallHostPin[] | null
  saveInstallHostPin?: (pin: InstallHostPin, stillValid: () => boolean) => Promise<void>
  prepareInstallKey?: (pin: InstallHostPin, stillValid: () => boolean) => Promise<InstallClientKey>
  /** Signs the approved text with the key of that app. Without it a signature request cannot be approved. */
  signMessage?: (request: { appId: string; requestId: string; message: string }) => Promise<AppSignature>
  onDelivery?: (records: AppAccessRecords) => Promise<void>
  onNotice?: (message: string) => void
  onSelectionRequired?: (selection: AppHandoffSelection) => void
  intervalMs?: number
}): DesktopAppHandoffPump {
  if (!isTauri()) return { stop: () => undefined, isBusy: () => false, decline: async () => undefined, select: async () => false }
  let loggedInitialPendingInvoke = false
  let loggedInitialPendingOutcome = false
  let active = true
  let busy = false
  let timer: ReturnType<typeof setTimeout> | undefined
  const reported = new Set<string>()
  const hostPlans = new Map<string, HostPlan | null>()
  const reportFailure = createAppHandoffFailureReporter(options.onNotice)
  let currentStage: AppHandoffFailureStage = 'pending'
  const pendingSelections = new Map<string, {
    handoff: PendingHandoff
    candidates: Array<{ credential: HandoffCredential }>
    selectionId: string
    hostPlan?: HostPlan
  }>()
  const interval = options.intervalMs ?? 750
  const schedule = () => { if (active) timer = setTimeout(() => void tick(), interval) }
  const pinHeads = (destination: string) => {
    const pins = options.installHostPins?.()
    return pins ? installHostPinHeads(pins, destination) : null
  }
  const getHostPlan = async (handoff: PendingHandoff) => {
    const destination = handoff.target!.dest
    const pins = pinHeads(destination)
    if (!pins) return null
    const heads = pins.map(pin => pin.id)
    const cached = hostPlans.get(handoff.handoffId)
    if (cached === null || (cached && sameHeads(cached.heads, heads))) return cached
    const result = await invoke<{ observed?: unknown; known?: unknown; code?: string; dedicatedKeyRequired?: boolean }>('app_handoff_install_host_keys', {
      handoffId: handoff.handoffId,
      migrate: !heads.length,
    })
    const current = pinHeads(destination)
    if (!canDeliverHandoff(active, handoff.expiresAt) || !current || !sameHeads(heads, current.map(pin => pin.id))) return null
    const observed = readHostKeys(result.observed)
    if (!observed.length) {
      hostPlans.set(handoff.handoffId, null)
      options.onNotice?.(t(installFailureNotices[result.code ?? 'HOST_KEY_UNKNOWN'] ?? installFailureNotices.HOST_KEY_UNKNOWN!))
      return null
    }
    const known = readHostKeys(result.known)
    const pinned = pins.length ? observed.find(key => pins.every(pin => pin.publicKey === key.publicKey)) : undefined
    const migrate = !pins.length ? observed.find(key => known.some(previous => previous.publicKey === key.publicKey)) : undefined
    const mode: HostPlan['mode'] = pinned ? 'pinned' : migrate ? 'migrate' : pins.length || known.length ? 'replace' : 'approve'
    const previousFingerprints = mode !== 'replace' ? [] : pins.length
      ? await Promise.all([...new Set(pins.map(pin => pin.publicKey))].map(installHostFingerprint))
      : [...new Set(known.map(key => key.fingerprint))]
    const plan: HostPlan = {
      ...(pinned ?? migrate ?? observed[0]!),
      mode,
      heads,
      previousFingerprints,
      dedicatedKeyRequired: result.dedicatedKeyRequired === true,
    }
    hostPlans.set(handoff.handoffId, plan)
    return plan
  }
  const prepareInstallPin = async (handoff: PendingHandoff, plan: HostPlan, expected: Array<{ credential: HandoffCredential }>) => {
    const destination = handoff.target!.dest
    const pins = pinHeads(destination)
    if (!canDeliverHandoff(active, handoff.expiresAt) || !pins || !sameHeads(plan.heads, pins.map(pin => pin.id))) return false
    if (plan.mode === 'pinned') return true
    if (!options.saveInstallHostPin) return false
    if (plan.mode !== 'migrate') {
      const current = await invoke<{ observed?: unknown }>('app_handoff_install_host_keys', { handoffId: handoff.handoffId, migrate: false })
      if (!canDeliverHandoff(active, handoff.expiresAt) ||
        !readHostKeys(current.observed).some(key => key.publicKey === plan.publicKey)) {
        hostPlans.delete(handoff.handoffId)
        options.onNotice?.(t(installFailureNotices.HOST_KEY_CHANGED!))
        return false
      }
    }
    const stillValid = () => canDeliverHandoff(active, handoff.expiresAt) &&
      sameCandidateSnapshot(expected, candidatesFor(options.entries(), handoff, options.canUseReference))
    if (!stillValid()) return false
    const pin = { id: crypto.randomUUID(), destination, publicKey: plan.publicKey, replaces: plan.heads }
    await options.saveInstallHostPin(pin, stillValid)
    const saved = pinHeads(destination)
    return canDeliverHandoff(active, handoff.expiresAt) && saved?.length === 1 && saved[0]?.id === pin.id
  }
  const notifySelection = (
    handoff: PendingHandoff,
    candidates: Array<{ credential: HandoffCredential }>,
    changedAfterDisplay: boolean,
    hostPlan?: HostPlan,
  ) => {
    const selectionId = crypto.randomUUID()
    const changed = changedExecutable(handoff, candidates, options.grants())
    pendingSelections.set(handoff.handoffId, { handoff, candidates, selectionId, hostPlan })
    options.onSelectionRequired?.({
      handoffId: handoff.handoffId,
      selectionId,
      displayName: handoff.purpose === 'server_secret_install'
        ? handoff.installRequester?.appId ?? observedAppIdentity(handoff.installRequester?.identity)?.path.split(/[\\/]/u).at(-1) ?? t('依頼元を確認できないローカルアプリ')
        : handoff.displayName,
      expiresAt: handoff.expiresAt,
      changedAfterDisplay,
      remembersApproval: handoff.purpose === 'server_secret_install' ? !hostPlan?.dedicatedKeyRequired && installRequester(handoff) !== null
        : usesItemGrant(handoff.purpose) && !requiresHumanApproval(handoff),
      ...(changed ? { changedExecutable: changed } : {}),
      ...(handoff.purpose === 'app_signature' ? signatureRequest(handoff) : {}),
      ...(handoff.target ? { destination: handoff.target.dest } : {}),
      ...(hostPlan?.dedicatedKeyRequired ? { dedicatedInstallKey: true } : {}),
      ...(hostPlan?.mode === 'approve' || hostPlan?.mode === 'replace'
        ? { installHost: { fingerprint: hostPlan.fingerprint, changed: hostPlan.mode === 'replace',
          previouslyPinned: hostPlan.heads.length > 0,
          previousFingerprints: hostPlan.previousFingerprints } } : {}),
      ...publicHandoffChoices(handoff, candidates),
    })
  }
  const deliver = async (handoff: PendingHandoff, selected: HandoffCredential, api?: HandoffCredential, auto = false, hostPlan?: HostPlan) => {
    if (!canDeliverHandoff(active, handoff.expiresAt)) return false
    currentStage = 'delivery'
    try {
      if (handoff.purpose === 'server_secret_install') {
        if (!selected.targetDest || !selected.serverSecretValue || !hostPlan) return false
        const pins = pinHeads(selected.targetDest)
        if (!pins?.length || !pins.every(pin => pin.publicKey === hostPlan.publicKey)) return false
        const args = {
          appId: handoff.appId,
          handoffId: handoff.handoffId,
          requestId: handoff.requestId,
          target: { dest: selected.targetDest, hostKeyVersion: 1, hostPublicKey: hostPlan.publicKey },
          secret: { value: selected.serverSecretValue },
        }
        if (hostPlan.dedicatedKeyRequired) {
          if (auto || pins.length !== 1 || !options.prepareInstallKey) return false
          const stillValid = () => canDeliverHandoff(active, handoff.expiresAt) &&
            candidatesFor(options.entries(), handoff, options.canUseReference)
              .some(candidate => sameCandidateSnapshot([candidate], [{ credential: selected }]))
          const key = await options.prepareInstallKey(pins[0]!, stillValid)
          if (!stillValid()) return false
          const signer = new Channel<{ requestId: string; data: number[] }>()
          signer.onmessage = ({ requestId, data }) => {
            void (async () => {
              if (!stillValid()) return
              const material = await importOpenSshPrivateKey(key.privateKey, '')
              const signature = await signSshData(material, Uint8Array.from(data))
              if (stillValid()) {
                await invoke('app_handoff_install_signature', { requestId, signature: Array.from(signature) })
              }
            })().catch(() => {
              // An invalid or expired signature closes the attempt in the desktop.
              void invoke('app_handoff_install_signature', { requestId, signature: [] }).catch(() => undefined)
            })
          }
          try {
            await invoke('app_handoff_deliver_dedicated', { ...args, publicKey: key.publicKey, signer })
          } finally {
            signer.onmessage = () => undefined
          }
        } else {
          await invoke('app_handoff_deliver', args)
        }
      } else if (handoff.purpose === 'app_signature') {
        if (auto || !options.signMessage) return false
        const { appId, handoffId, requestId } = handoff
        const signature = await options.signMessage({ appId, requestId, message: handoff.message! })
        if (!canDeliverHandoff(active, handoff.expiresAt)) return false
        await invoke('app_handoff_deliver', { appId, handoffId, requestId, signature })
      } else {
        await invoke('app_handoff_deliver', credentialDeliveryArguments(handoff, selected, api))
      }
    } catch (error) {
      const code = typeof error === 'string' ? error : ''
      if (handoff.purpose === 'server_secret_install' && Object.hasOwn(installFailureNotices, code)) {
        pendingSelections.delete(handoff.handoffId)
        options.onNotice?.(t(installFailureNotices[code]!))
        return 'install-failed' as const
      }
      reportFailure('delivery', error)
      throw error
    }
    pendingSelections.delete(handoff.handoffId)
    options.onNotice?.(handoff.purpose === 'server_secret_install'
      ? serverInstallSuccessNotice(selected.targetDest!, selected.serverSecretFieldLabel ?? t('秘密値'), hostPlan?.mode === 'migrate')
      : handoff.purpose === 'app_signature' ? t('{displayName}へ署名を渡しました', { displayName: handoff.displayName })
      : handoff.purpose === 'mail_account' || handoff.purpose === 'mail_account_provision'
        ? t('{displayName}へメールアカウントの情報を渡しました', { displayName: handoff.displayName })
        : t('{displayName}へ解錠情報を渡しました', { displayName: handoff.displayName }))
    if (selected.space && options.onDelivery) {
      const at = new Date().toISOString()
      const entryId = selected.entryId ?? selected.id
      const isInstall = handoff.purpose === 'server_secret_install'
      const requester = isInstall ? installRequester(handoff) : null
      const binding = requester && !auto ? await installationBinding(selected) : null
      const identity = isInstall ? requester?.identity : observedAppIdentity(handoff.appIdentity)
      const appId = requester?.appId ?? handoff.appId
      const appLabel = requester?.appId ?? handoff.displayName
      await options.onDelivery({
        proposals: !auto && identity && (isInstall ? binding : usesItemGrant(handoff.purpose)) ? [{ proposalId: crypto.randomUUID(), appId,
          appLabel, entryId, entrySpace: selected.space, purpose: handoff.purpose,
          ...(binding ? { installation: binding } : {}),
          binaryPath: identity.path, binarySha256: identity.sha256, createdAt: at }] : [],
        logs: deliveryLogs(api ? [selected, api] : [selected], { at, appId, appLabel, auto }),
      })
    }
    return true
  }
  const tick = async () => {
    if (busy) return schedule()
    busy = true
    try {
      for (const [handoffId, selection] of pendingSelections) {
        if (!canDeliverHandoff(active, selection.handoff.expiresAt)) pendingSelections.delete(handoffId)
      }
      currentStage = 'pending'
      if (!loggedInitialPendingInvoke) {
        loggedInitialPendingInvoke = true
        console.info('[KagiHub] app_handoff_pending invoke started')
      }
      const raw = await invoke<unknown[]>('app_handoff_pending')
      if (!loggedInitialPendingOutcome) {
        loggedInitialPendingOutcome = true
        console.info('[KagiHub] app_handoff_pending invoke returned', { count: raw.length })
      }
      const pending = raw.filter(validPending)
      for (const id of hostPlans.keys()) {
        if (!pending.some(handoff => handoff.handoffId === id)) hostPlans.delete(id)
      }
      await runEachHandoff(pending, async (handoff) => {
        if (handoff.purpose === 'server_secret_install' && (!acceptsInstallRequest(handoff) || handoff.hostKeyVersion !== 1)) {
          if (!reported.has('serverSecretInstallOldBroker')) {
            reported.add('serverSecretInstallOldBroker')
            options.onNotice?.(t('秘密を配置するにはブローカーを更新してください。'))
          }
          return
        }
        if (!canDeliverHandoff(active, handoff.expiresAt)) {
          pendingSelections.delete(handoff.handoffId)
          return
        }
        currentStage = 'processing'
        const entries = options.entries()
        let candidates = candidatesFor(entries, handoff, options.canUseReference)
        if (!reported.has(handoff.handoffId)) {
          currentStage = 'candidate-report'
          await invoke('app_handoff_report_candidates', {
            appId: handoff.appId,
            handoffId: handoff.handoffId,
            candidateCount: candidates.filter(({ credential }) => credential.provisionRole !== 'api').length,
          })
          reported.add(handoff.handoffId)
          if (!canDeliverHandoff(active, handoff.expiresAt)) return
          currentStage = 'processing'
          const currentCandidates = candidatesFor(options.entries(), handoff, options.canUseReference)
          candidates = currentCandidates
          if (candidates.length === 0) {
            options.onNotice?.(t('{displayName}から頼まれた情報が金庫に見つかりませんでした', { displayName: handoff.displayName }))
          }
        }
        if (!canDeliverHandoff(active, handoff.expiresAt)) return
        const hostPlan = handoff.purpose === 'server_secret_install' && candidates.length ? await getHostPlan(handoff) : undefined
        if (!canDeliverHandoff(active, handoff.expiresAt) || (handoff.purpose === 'server_secret_install' && candidates.length && !hostPlan)) return
        let canAutoDeliver = shouldAutoDeliverHandoff(handoff, candidates, options.grants())
        if (handoff.purpose === 'server_secret_install' && candidates.length === 1) {
          const binding = await approvedInstallation(handoff, candidates[0]!.credential, options.grants)
          const latest = candidatesFor(options.entries(), handoff, options.canUseReference)
          canAutoDeliver = binding !== undefined && sameCandidateSnapshot(candidates, latest) &&
            !hostPlan?.dedicatedKeyRequired &&
            (hostPlan?.mode === 'pinned' || hostPlan?.mode === 'migrate')
          candidates = latest
        }
        if (!canDeliverHandoff(active, handoff.expiresAt)) return
        if (!canAutoDeliver) {
          const previous = pendingSelections.get(handoff.handoffId)
          if (candidates.length > 0 || previous) {
            if (!previous || previous.hostPlan !== hostPlan || !sameCandidateSnapshot(previous.candidates, candidates)) {
              notifySelection(handoff, candidates, Boolean(previous), hostPlan ?? undefined)
            }
          }
          return
        }
        const previous = pendingSelections.get(handoff.handoffId)
        if (previous) {
          if (previous.hostPlan !== hostPlan || !sameCandidateSnapshot(previous.candidates, candidates)) {
            notifySelection(handoff, candidates, true, hostPlan ?? undefined)
          }
          return
        }
        if (hostPlan && !await prepareInstallPin(handoff, hostPlan, candidates)) return
        if (hostPlan && !await approvedInstallation(handoff, candidates[0]!.credential, options.grants)) return
        if (!sameCandidateSnapshot(candidates, candidatesFor(options.entries(), handoff, options.canUseReference))) return
        await deliver(handoff, candidates[0]!.credential, undefined, true, hostPlan ?? undefined)
      }, (error) => reportFailure(currentStage, error))
    } catch (error) {
      if (currentStage === 'pending' && loggedInitialPendingInvoke && !loggedInitialPendingOutcome) {
        loggedInitialPendingOutcome = true
        console.error('[KagiHub] app_handoff_pending invoke failed')
      }
      reportFailure(currentStage, error)
    } finally {
      busy = false
      schedule()
    }
  }
  void tick()
  return {
    stop: () => { active = false; pendingSelections.clear(); if (timer) clearTimeout(timer) },
    isBusy: () => busy,
    decline: async (appId, handoffId) => {
      try {
        await invoke('app_handoff_deny', { appId, handoffId })
      } catch (error) {
        reportFailure('processing', error)
      }
    },
    select: async (handoffId, credentialId, selectionId, apiId) => {
      const pending = pendingSelections.get(handoffId)
      if (!pending || pending.selectionId !== selectionId || !canDeliverHandoff(active, pending.handoff.expiresAt) || busy) return false
      busy = true
      currentStage = 'processing'
      try {
        const hostPlan = pending.hostPlan
        const requireHello = hostPlan?.mode === 'approve' || hostPlan?.mode === 'replace'
        if (hostPlan) {
          const current = pinHeads(pending.handoff.target!.dest)
          if (!current || !sameHeads(hostPlan.heads, current.map(pin => pin.id))) return false
        }
        if (requireHello ? !await options.confirmApproval?.(true) :
          (usesItemGrant(pending.handoff.purpose) || pending.handoff.purpose === 'server_secret_install' || pending.handoff.purpose === 'app_signature') &&
          options.confirmApproval && !await options.confirmApproval()) return 'approval-cancelled'
        const currentCandidates = candidatesFor(options.entries(), pending.handoff, options.canUseReference)
        const choice = resolveHandoffSelection(pending.handoff, pending.candidates, currentCandidates, credentialId, apiId)
        if (choice.state === 'changed') notifySelection(pending.handoff, currentCandidates, true, hostPlan)
        if (choice.state !== 'ready') return false
        if (hostPlan && !await prepareInstallPin(pending.handoff, hostPlan, currentCandidates)) return false
        const latest = candidatesFor(options.entries(), pending.handoff, options.canUseReference)
        if (!sameCandidateSnapshot(currentCandidates, latest)) return false
        return await deliver(pending.handoff, choice.selected, choice.api, false, hostPlan)
      } catch (error) {
        reportFailure(currentStage, error)
        throw error
      } finally {
        busy = false
      }
    },
  }
}
