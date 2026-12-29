import { parseSyncUrl } from './syncUrl'
import type { VaultSession } from '../storage/vaultPersistence'
import { base32Decode, base32Encode, fromBase64Url, generatePairingKeyPair, toBase64Url, type PairingKeyPair } from '../core'
import { createTransferInviteSecret } from '../core/transferAuthentication'
import { HttpDevicePairingClient, type DevicePairingMode } from './syncClient'
import { readVaultSyncConfig } from './vaultSync'
import { t } from '../i18n/translate.ts'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu
const PAIRING_CODE = /^[A-Za-z0-9_-]{43}$/u
const REQUIRED_PACKAGE_KEYS = ['format', 'version', 'syncBaseUrl', 'pairingId', 'pairingCode', 'organizationId', 'userId', 'mode', 'targetDeviceId', 'expiresAt', 'senderPublicKey', 'role'] as const

const PACKAGE_KEYS = [...REQUIRED_PACKAGE_KEYS, 'recovery'] as const

export interface DevicePairingInvitationPackage {
  format: 'key-vault-device-pairing'
  version: 3
  syncBaseUrl: string
  pairingId: string
  pairingCode: string
  organizationId: string
  userId: string
  mode: DevicePairingMode
  targetDeviceId: string | null
  expiresAt: string
  senderPublicKey: string
  role: VaultSession['identity']['role']
  recovery?: true
}

export interface ActiveDevicePairing {
  invitation: DevicePairingInvitationPackage
  expiresAt: string
  secret: Uint8Array
  keyPair: PairingKeyPair | null
}

function normalizeSyncBaseUrl(value: string): string {
  const url = parseSyncUrl(value)
  if (url.username || url.password || url.search || url.hash) throw new Error(t('追加端末パッケージの同期URLが正しくありません。'))
  if (url.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(url.hostname)) {
    throw new Error(t('追加端末パッケージの同期URLはHTTPSではありません。'))
  }
  return url.href.replace(/\/$/u, '')
}

export function parseDevicePairingInvitation(value: unknown): DevicePairingInvitationPackage {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(t('追加端末パッケージの形式が正しくありません。'))
  const input = value as Partial<Record<(typeof PACKAGE_KEYS)[number], unknown>>
  const keys = Object.keys(value)
  if (REQUIRED_PACKAGE_KEYS.some((key) => !Object.hasOwn(value, key)) || keys.some((key) => !(PACKAGE_KEYS as readonly string[]).includes(key))) {
    throw new Error(t('追加端末パッケージに許可されていない項目があります。'))
  }
  if (input.format !== 'key-vault-device-pairing' || input.version !== 3
    || typeof input.syncBaseUrl !== 'string' || typeof input.pairingId !== 'string'
    || typeof input.pairingCode !== 'string' || typeof input.organizationId !== 'string' || typeof input.userId !== 'string'
    || (input.mode !== 'new-device' && input.mode !== 'reconnect-current')
    || (input.targetDeviceId !== null && typeof input.targetDeviceId !== 'string')
    || typeof input.expiresAt !== 'string' || !Number.isFinite(Date.parse(input.expiresAt))
    || !isPairingPublicKey(input.senderPublicKey)
    || (input.role !== 'owner' && input.role !== 'manager' && input.role !== 'member')
    || ('recovery' in input && (input.recovery !== true || input.mode !== 'new-device' || input.role === 'owner'))
    || !UUID.test(input.pairingId) || !PAIRING_CODE.test(input.pairingCode)
    || !UUID.test(input.organizationId) || !UUID.test(input.userId)
    || (input.targetDeviceId !== null && !UUID.test(input.targetDeviceId))
    || (input.mode === 'reconnect-current') !== (input.targetDeviceId !== null)) {
    throw new Error(t('追加端末パッケージの形式が正しくありません。'))
  }
  return {
    format: input.format, version: input.version, syncBaseUrl: normalizeSyncBaseUrl(input.syncBaseUrl),
    pairingId: input.pairingId, pairingCode: input.pairingCode,
    organizationId: input.organizationId, userId: input.userId, mode: input.mode,
    targetDeviceId: input.targetDeviceId,
    expiresAt: new Date(input.expiresAt).toISOString(),
    senderPublicKey: input.senderPublicKey, role: input.role,
    ...(input.recovery === true ? { recovery: true as const } : {}),
  }
}

function isPairingPublicKey(value: unknown): value is string {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{87}$/u.test(value)) return false
  const bytes = fromBase64Url(value)
  return bytes.length === 65 && bytes[0] === 4 && toBase64Url(bytes) === value
}

export function decodeDevicePairingInviteCode(value: string): Uint8Array {
  const code = value.trim().toUpperCase()
  if (!/^[A-Z2-7]{26}$/u.test(code)) throw new Error(t('接続用の26文字コードを確認してください。'))
  const secret = base32Decode(code)
  if (secret.length !== 16 || base32Encode(secret) !== code) {
    secret.fill(0)
    throw new Error(t('接続用の26文字コードを確認してください。'))
  }
  return secret
}

export function parseDevicePairingQr(text: string): { invitation: DevicePairingInvitationPackage; secret: Uint8Array } {
  if (text.length > 64 * 1024) throw new Error(t('追加端末パッケージが大きすぎます。'))
  let packet: unknown
  try { packet = JSON.parse(text) } catch { throw new Error(t('追加端末のQRではありません。')) }
  if (!packet || typeof packet !== 'object' || Object.keys(packet).length !== 2 ||
      !('invitation' in packet) || !('inviteCode' in packet) || typeof packet.inviteCode !== 'string') {
    throw new Error(t('追加端末のQRではありません。'))
  }
  const invitation = parseDevicePairingInvitation(packet.invitation)
  return { invitation, secret: decodeDevicePairingInviteCode(packet.inviteCode) }
}

export function clearDevicePairingSecrets(state: Pick<ActiveDevicePairing, 'secret' | 'keyPair'>): void {
  state.secret.fill(0)
  state.keyPair = null
}

export async function startDevicePairingInvitation(
  session: VaultSession,
  mode: DevicePairingMode = 'new-device',
  recoveryStaff?: { id: string; role: 'manager' | 'member' },
): Promise<ActiveDevicePairing> {
  if (recoveryStaff && (mode !== 'new-device' || session.identity.role !== 'owner' ||
      session.identity.userId !== session.identity.ownerUserId || recoveryStaff.id === session.identity.userId)) {
    throw new Error(t('確認済みの管理者端末でスタッフの復旧を開始してください。'))
  }
  const config = await readVaultSyncConfig(session)
  if (!config) throw new Error(t('同期設定がありません。先に同期サーバーへ接続してください。'))
  const keyPair = await generatePairingKeyPair()
  const started = await new HttpDevicePairingClient(config.baseUrl).start(
    config.deviceToken, mode, recoveryStaff?.id, keyPair.publicKey,
  )
  const invitation = parseDevicePairingInvitation({
    format: 'key-vault-device-pairing', version: 3, syncBaseUrl: config.baseUrl,
    pairingId: started.pairingId, pairingCode: started.pairingCode,
    organizationId: started.organizationId, userId: started.userId, mode: started.mode,
    targetDeviceId: started.targetDeviceId ?? null, expiresAt: started.expiresAt,
    senderPublicKey: keyPair.publicKey, role: recoveryStaff?.role ?? session.identity.role,
    ...(started.recovery === true ? { recovery: true } : {}),
  })
  if (invitation.organizationId !== session.identity.organizationId || invitation.userId !== (recoveryStaff?.id ?? session.identity.userId) ||
      invitation.recovery !== (recoveryStaff ? true : undefined) ||
      invitation.mode !== mode || started.senderPublicKey !== keyPair.publicKey ||
      Date.parse(invitation.expiresAt) <= Date.now()) {
    throw new Error(t('端末追加の利用者情報が一致しません。'))
  }
  return { invitation, expiresAt: invitation.expiresAt, secret: createTransferInviteSecret(), keyPair }
}

export async function cancelDevicePairingInvitation(session: VaultSession, pairingId: string): Promise<void> {
  const config = await readVaultSyncConfig(session)
  if (!config) return
  await new HttpDevicePairingClient(config.baseUrl).cancel(pairingId, config.deviceToken)
}
