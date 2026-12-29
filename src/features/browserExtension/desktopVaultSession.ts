import { confirmAction } from '../../core/confirmAction'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { sealUseOnlyCapsuleWeb, fromB64url } from '../../core/useOnlyCapsule'
import { isIdentityUuid } from '../../core/identityUuid'
import { buildExtensionCredentials, buildExtensionFillItems } from '../../integrations/browserExtension'
import { grantsForExtension, type AppAccessState } from '../appGrants/appGrants'
import type { FieldReferenceOptions } from '../vault/fieldReferences'
import type { VaultEntry } from '../vault/types'
import { desktopPasswordCapturePublicKey } from './desktopPasswordCaptureInbox'
import type { TrustedExtensionKeys } from './trustedExtensionKeys'
import {
  isToken, pairingCode, pairingCommitment, randomToken, readableCode, signDesktopAnswer,
  type DesktopAnswer, type DesktopRequest, type DesktopSigningKey,
} from '../../../extension/desktop-trust.js'
import { t } from '../../i18n/translate.ts'

// The desktop window hands its unlocked session to the browser extension through the native host.
// Only keys the person allowed in this window receive a capsule; the capsule is sealed to the
// extension's non-extractable key.
const SHARE_ID = 'c9e19ed7-cf65-49d4-b8db-6c7653f422ea'

export interface PendingSessionRequest {
  request_id: string
  device_fill_key_id: string
  public_key_base64url: string
  /** Missing in requests from an extension that is older than the signed answers. */
  step?: DesktopRequest['step']
  challenge?: string
  commitment?: string
  nonce?: string
}

export async function fingerprint(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', fromB64url(value) as BufferSource)
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('')
}

/**
 * An approved id stays bound to its public-key fingerprint.
 * A refusal is remembered for this run of the window only, so a mistaken "no" is undone by reopening it.
 */
export function extensionKeyStatus(
  request: PendingSessionRequest, keyFingerprint: string, trusted: TrustedExtensionKeys, deniedThisRun: ReadonlySet<string>,
): 'trusted' | 'denied' | 'unknown' {
  if (!isIdentityUuid(request.device_fill_key_id)) return 'denied'
  if (Object.hasOwn(trusted, request.device_fill_key_id)) {
    return trusted[request.device_fill_key_id] === keyFingerprint ? 'trusted' : 'denied'
  }
  if (deniedThisRun.has(`${request.device_fill_key_id}:${keyFingerprint}`)) return 'denied'
  return 'unknown'
}

const deniedThisRun = new Set<string>()
const pairings = new Map<string, PendingPairing>()
let toldOutdated = false
const answered = new Set<string>()
let servicing = false

/** What the desktop hands the extension: every item the extension may hold, and how to narrow them. */
export interface DesktopVaultSessionInput {
  entries: VaultEntry[]
  appAccess: AppAccessState
  canUseReference?: FieldReferenceOptions['canUse']
  /** Drops re-prompt items without a live pass (App.tsx extensionNarrow), the same as syncBrowserExtension. */
  narrow: (entries: VaultEntry[]) => VaultEntry[]
}

/** What this window knows about the extensions that ask. */
export interface DesktopTrustState {
  trusted: TrustedExtensionKeys
  denied: ReadonlySet<string>
  /** Connections waiting for the extension to open its sealed random value, by key. */
  pairings: Map<string, PendingPairing>
  /** This installation's signing key; `create` makes one when there is none yet. */
  signingKey: (create: boolean) => Promise<DesktopSigningKey | null>
}
export interface PendingPairing { commitment: string; appNonce: string; startedAt: number }

const PAIRING_LIFETIME_MS = 2 * 60_000
const MAX_PENDING_PAIRINGS = 8
const ANSWER_LIFETIME_MS = 60_000

/**
 * Answers one request. `code` is set when the person has to compare the number on both screens and decide.
 * `outdated` marks an extension from before answers were signed: it gets nothing until it is updated.
 */
export async function answerDesktopVaultSessionRequest(
  request: PendingSessionRequest, input: DesktopVaultSessionInput, trust: DesktopTrustState, now = Date.now(),
): Promise<{ keyFingerprint: string; response: Record<string, unknown>; code?: string; outdated?: boolean }> {
  const keyFingerprint = await fingerprint(request.public_key_base64url)
  if (!isDesktopRequest(request)) {
    return { keyFingerprint, response: sessionAnswer(request.request_id, 'denied'), outdated: request.step === undefined && request.challenge === undefined }
  }
  const signed = async (answer: Partial<DesktopAnswer> & { status: DesktopAnswer['status'] }, create = false) => {
    const complete = { expires_at: now + ANSWER_LIFETIME_MS, ...sessionAnswer(request.request_id, answer.status), ...answer }
    const key = await trust.signingKey(create)
    // Without a key no extension was ever connected here; the unsigned answer tells it to connect again.
    return { ...(key ? await signDesktopAnswer(request, complete, key) : sessionAnswer(request.request_id, answer.status)) }
  }
  const status = extensionKeyStatus(request, keyFingerprint, trust.trusted, trust.denied)
  if (status === 'denied') return { keyFingerprint, response: await signed({ status: 'denied' }) }

  const pairingId = `${request.device_fill_key_id}:${keyFingerprint}`
  if (request.step === 'pair_start') {
    if (!isToken(request.commitment)) return { keyFingerprint, response: await signed({ status: 'denied' }) }
    const appNonce = randomToken()
    trust.pairings.delete(pairingId)
    trust.pairings.set(pairingId, { commitment: request.commitment, appNonce, startedAt: now })
    if (trust.pairings.size > MAX_PENDING_PAIRINGS) trust.pairings.delete(trust.pairings.keys().next().value!)
    return { keyFingerprint, response: await signed({ status: 'pairing', app_nonce: appNonce }, true) }
  }
  if (request.step === 'pair_confirm') {
    // One try per seal: a second value for the same seal would let a caller search for a matching number.
    const pending = trust.pairings.get(pairingId)
    trust.pairings.delete(pairingId)
    const key = await trust.signingKey(false)
    if (!pending || !key || now - pending.startedAt > PAIRING_LIFETIME_MS || !isToken(request.nonce) ||
      await pairingCommitment(request, request.nonce) !== pending.commitment) return { keyFingerprint, response: await signed({ status: 'denied' }) }
    const code = await pairingCode({ request, appPublicKey: key.publicKey, extensionNonce: request.nonce, appNonce: pending.appNonce })
    return { keyFingerprint, response: await signed({ status: 'consent_required' }), code }
  }
  if (status === 'unknown') return { keyFingerprint, response: await signed({ status: 'consent_required' }) }
  return { keyFingerprint, response: await signed(await buildDesktopVaultSessionResponse(request, input, now)) }
}

function isDesktopRequest(request: PendingSessionRequest): request is PendingSessionRequest & DesktopRequest {
  return isToken(request.challenge) && ['session', 'pair_start', 'pair_confirm'].includes(request.step ?? '')
}

export async function serviceDesktopVaultSessionRequests(input: DesktopVaultSessionInput & {
  /** The entries of this pass still belong to the open vault. */
  isCurrent: () => boolean
  /** The same vault is still unlocked, even when a sync or a save replaced its session meanwhile. */
  isUnlocked: () => boolean
  readTrustedKeys: () => Promise<TrustedExtensionKeys>
  rememberTrustedKey: (id: string, fingerprint: string) => Promise<void>
  signingKey: DesktopTrustState['signingKey']
  /** An extension from before the signed answers asked. Called once per run of the window. */
  onOutdatedExtension: () => void
}): Promise<void> {
  // The window polls every 500 ms; one pass at a time, and each request is answered once.
  if (!isTauri() || servicing) return
  servicing = true
  try {
    // fill_session.rs vault_session_pending: the oldest waiting request, or null.
    const request = await invoke<PendingSessionRequest | null>('vault_session_pending')
    if (!request || answered.has(request.request_id)) return
    answered.add(request.request_id)
    if (answered.size > 256) answered.clear()
    const respond = (response: Record<string, unknown>) =>
      invoke('vault_session_respond', { requestId: request.request_id, response })
    if (!input.isCurrent()) { await respond(sessionAnswer(request.request_id, 'locked')); return }
    const trusted = await input.readTrustedKeys()
    if (!input.isCurrent()) { await respond(sessionAnswer(request.request_id, 'locked')); return }
    const { keyFingerprint, response, code, outdated } = await answerDesktopVaultSessionRequest(request, input,
      { trusted, denied: deniedThisRun, pairings, signingKey: input.signingKey })
    if (outdated && !toldOutdated) { toldOutdated = true; input.onOutdatedExtension() }
    // Creating the signing key saves the vault, so only an answer that carries items needs this very session.
    const stillOpen = response.status === 'ok' ? input.isCurrent : input.isUnlocked
    // Answer before asking, so the browser already shows its number when this window comes up.
    await respond(stillOpen() ? response : sessionAnswer(request.request_id, 'locked'))
    if (code && input.isUnlocked()) {
      // The person is usually in the browser, so bring this window up first or the question sits behind it.
      const main = getCurrentWindow()
      await main.unminimize().catch(() => undefined)
      await main.setFocus().catch(() => undefined)
      if (!input.isUnlocked()) return
      const allowed = await confirmAction(t('ブラウザの鍵ハブ拡張が、このデスクトップとつなぎたいと求めています。\n\n番号: {code}\n\nブラウザの画面に同じ番号が出ている時だけ「OK」を押してください。番号が違う時や、自分で始めていない時は「キャンセル」を押してください。\n\nつなぐと、デスクトップで解錠している間は拡張も解錠されます。', { code: readableCode(code) }))
      if (!allowed) {
        deniedThisRun.add(`${request.device_fill_key_id}:${keyFingerprint}`)
        return
      }
      if (input.isUnlocked()) await input.rememberTrustedKey(request.device_fill_key_id, keyFingerprint)
    }
  } finally {
    servicing = false
  }
}

export async function buildDesktopVaultSessionResponse(request: PendingSessionRequest, input: DesktopVaultSessionInput,
  now = Date.now()): Promise<DesktopAnswer> {
  const expiresAt = now + 5 * 60_000
  const entries = input.narrow(input.entries)
  const payload = JSON.stringify({
    credentials: buildExtensionCredentials(entries, input.canUseReference),
    fillItems: buildExtensionFillItems(entries, input.canUseReference),
    appGrants: grantsForExtension(input.appAccess),
    passwordCapture: await desktopPasswordCapturePublicKey(),
  })
  const capsule = await sealUseOnlyCapsuleWeb({
    share_id: SHARE_ID, entry_ref: request.request_id, recipient_device_id: request.device_fill_key_id,
    device_fill_key_id: request.device_fill_key_id, capsule_revision: 1, allowed_origins: [],
    recipientPublicKey: fromB64url(request.public_key_base64url),
    plaintext: { fields: [{ purpose: 'password', label: 'vault-session-v1', value: payload }], macro_id: null },
  })
  return { ...sessionAnswer(request.request_id, 'ok'), capsule, expires_at: expiresAt }
}

/** The envelope fill_session.rs write_vault_session_response_to and fill-host.ts relayVaultSessionRequest accept. */
export function sessionAnswer(requestId: string, status: DesktopAnswer['status']) {
  return { schema_version: 1 as const, request_id: requestId, status }
}
