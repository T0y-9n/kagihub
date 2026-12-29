import type { VaultSignerHolder } from '../../core/deviceIdentity'
import type { PreparedDeviceSigner } from '../../core/deviceSigningKey'
import {
  publicSignerSessionFromPrepared,
  startCodeReiSigningPump,
  type CommanderApprovalKind, type KeyVaultSigningRequest,
  type FreshSigningAuthority,
  type NativeSigningBridge,
  type SigningPump,
  type SigningRequestFailure,
  type SignedRequestNotice,
} from '../../core/codeReiSigningBridge'
import { revocationView, type SigningStateSnapshot } from '../../sync/signingState'
import { t } from '../../i18n/translate'

/**
 * Starts the Code:Rei signing pump for a vault that has just been unlocked.
 * The pump publishes the public signer session to the broker, so the Code:Rei resident can start.
 * Each signing request re-reads the signing state and refuses one older than the state seen at unlock.
 */
export async function startUnlockedCodeReiSigning(options: {
  holder: VaultSignerHolder
  prepared: PreparedDeviceSigner
  initialAuthority: SigningStateSnapshot
  readAuthority: () => Promise<SigningStateSnapshot>
  bridge?: NativeSigningBridge
  pollIntervalMs?: number
  confirmApproval?: (kind: CommanderApprovalKind, request: KeyVaultSigningRequest) => Promise<boolean | null>
  canConfirmApproval?: () => boolean
  canSign?: () => boolean
  onApprovalWaiting?: (count: number) => void
  onApprovalDeferred?: (id: string) => void
  onRequestFailure?: (failure: SigningRequestFailure) => void
  onRequestSigned?: (request: SignedRequestNotice) => void
  onAutomaticSigningWarning?: (warning: boolean) => void
}): Promise<SigningPump> {
  const { prepared, initialAuthority } = options
  let latestRevision = initialAuthority.revision
  const signerSession = await publicSignerSessionFromPrepared(prepared, crypto.randomUUID(), prepared.unlockEpoch)
  return startCodeReiSigningPump({
    holder: options.holder,
    prepared,
    signerSession,
    canConfirmApproval: options.canConfirmApproval,
    canSign: options.canSign,
    onApprovalWaiting: options.onApprovalWaiting,
    onApprovalDeferred: options.onApprovalDeferred,
    ...(options.confirmApproval ? { confirmApproval: options.confirmApproval } : {}),
    ...(options.bridge ? { bridge: options.bridge } : {}),
    ...(options.pollIntervalMs ? { pollIntervalMs: options.pollIntervalMs } : {}),
    ...(options.onRequestFailure ? { onRequestFailure: options.onRequestFailure } : {}),
    ...(options.onRequestSigned ? { onRequestSigned: options.onRequestSigned } : {}),
    ...(options.onAutomaticSigningWarning ? { onAutomaticSigningWarning: options.onAutomaticSigningWarning } : {}),
    authority: async (): Promise<FreshSigningAuthority> => {
      const fresh = await options.readAuthority()
      if (fresh.revision < latestRevision) {
        throw new Error('SIGNING_STATE_ROLLBACK')
      }
      latestRevision = fresh.revision
      return {
        revocation: revocationView(fresh),
        deviceId: fresh.currentDevice.deviceId,
        signingKeyId: fresh.activeSigningKey.signingKeyId,
        keyGeneration: fresh.activeSigningKey.keyGeneration,
        publicKeyBase64Url: fresh.activeSigningKey.publicKeyBase64Url,
      }
    },
  })
}

const RETRY_FIRST_DELAY_MS = 2_000
const RETRY_MAX_DELAY_MS = 30_000

/**
 * True when starting Code:Rei signing failed because the sync server could not be reached or was busy
 * (fetch's network TypeError, or HTTP 408, 429, 5xx), so the same start can succeed later.
 * A TypeError from our own code ("Cannot read properties…") is not a network drop and is not retried.
 */
export function isTransientSigningStartFailure(error: unknown): boolean {
  if (error instanceof TypeError) return /fetch|network|load failed/i.test(error.message)
  const status = (error as { status?: unknown } | null)?.status
  if (typeof status !== 'number') return false
  return status === 408 || status === 429 || (status >= 500 && status <= 599)
}

/**
 * Runs one start of Code:Rei signing and, while it fails with a network drop, waits and starts again
 * (2 s, doubling, at most 30 s) until it succeeds or the vault is locked (isCurrent false).
 * Otherwise the vault would have to be locked and unlocked by hand. Other failures are handed back.
 */
export async function startSigningWithRetry(options: {
  attempt: () => Promise<void>
  isCurrent: () => boolean
  onWaiting: (message: string) => void
  wait: (ms: number) => Promise<void>
}): Promise<void> {
  let delayMs = RETRY_FIRST_DELAY_MS
  for (;;) {
    try {
      await options.attempt()
      return
    } catch (error) {
      if (!isTransientSigningStartFailure(error)) throw error
      if (!options.isCurrent()) return
      const reason = error instanceof Error ? error.message : 'UNKNOWN_ERROR'
      options.onWaiting(t('アプリの署名連携: 同期サーバーにつながりません（{reason}）。つながり次第、自動で取り直します。', { reason }))
      await options.wait(delayMs)
      if (!options.isCurrent()) return
      delayMs = Math.min(delayMs * 2, RETRY_MAX_DELAY_MS)
    }
  }
}

/**
 * Refuses to sign when a browser syncs with a desktop device's token. The server keeps one signing key per device,
 * and each client makes its own key, so the two would take the one place from each other (409, and
 * "renew" from the browser would have evicted the desktop key that Code:Rei signs with). The browser has to be
 * connected as a device of its own instead.
 */
export function assertSigningDeviceIsThisClient(deviceClientType: string, inDesktopApp: boolean): void {
  if (!inDesktopApp && deviceClientType === 'desktop') throw new Error('SIGNING_DEVICE_SHARED_WITH_DESKTOP')
}

/** What the red band says when Code:Rei signing cannot start, and whether the repair button is offered. */
export function codeReiSigningFailure(error: unknown, repair: boolean): { message: string; repairAvailable: boolean } {
  const code = error instanceof Error ? error.message : 'UNKNOWN_ERROR'
  if (code === 'SIGNING_DEVICE_SHARED_WITH_DESKTOP') {
    return { message: t('この画面はデスクトップのアプリと同じ端末として同期しているため、アプリの署名はデスクトップのアプリで行います。この画面でも署名するには、別の端末としてつなぎ直してください。'), repairAvailable: false }
  }
  if (code === 'SIGNING_REGISTRY_BINDING_MISMATCH') {
    return { message: t('アプリの署名に使うこの端末の鍵が同期サーバーの登録と一致しません。'), repairAvailable: true }
  }
  if (code === 'SIGNING_STATE_ROLLBACK') {
    return { message: t('アプリの署名連携を開始できません。同期サーバーから、前に受け取ったものより古い署名の情報が届きました。サーバーを控えから戻していないかを管理者に確かめてください。'), repairAvailable: repair }
  }
  if (code === 'CURRENT_DEVICE_UNAVAILABLE') {
    return { message: t('アプリの署名連携を開始できません。この端末が同期サーバーの端末の一覧に見つかりません。この端末の登録が残っているかを管理者に確かめてください。'), repairAvailable: repair }
  }
  return { message: t('アプリの署名連携を開始できません: {code}', { code }), repairAvailable: repair }
}
