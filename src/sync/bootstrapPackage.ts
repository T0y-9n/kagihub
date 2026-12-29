import { parseSyncUrl } from './syncUrl'
import { fromBase64Url, randomBytes, toBase64Url, type WrappedSpaceKey } from '../core'
import { VaultSignerHolder } from '../core/deviceIdentity'
import { prepareDeviceSigner, projectVerifiedEd25519Raw32, readBoundDeviceId, readDeviceSigningPublicKey, type PreparedDeviceSigner } from '../core/deviceSigningKey'
import { sha256Hex } from '../core/encoding'
import { isIdentityUuid } from '../core/identityUuid'
import { assertOwnerRotationSigner, sameVaultRotationSigner, type VerifiedOwnerRotationSigner } from '../core/vaultRotationRecord'
import { indexedDbDeviceLocalStore } from '../storage/deviceLocalStore'
import { indexedDbEncryptedVaultStore, type StoredVaultMetadata } from '../storage/encryptedVaultStore'
import type { VaultSession } from '../storage/vaultPersistence'
import { t } from '../i18n/translate.ts'

/** A web vault syncs with the site that serves it. The desktop app has no server until its user enters one. */
export function defaultSyncBaseUrl(origin: string): string {
  if (!URL.canParse(origin)) return ''
  const { protocol, hostname } = new URL(origin)
  return protocol === 'https:' && hostname !== 'localhost' && !hostname.endsWith('.localhost') ? `${origin}/api` : ''
}

export interface BootstrapProfile {
  organizationName: string
  ownerEmail: string
  ownerDisplayName: string
  ownerDeviceName: string
  syncBaseUrl: string
  allowedOrigin: string
}

interface OwnerSigningKey {
  signingKeyId: string
  publicKey: string
  generation: 1
}

export function projectOwnerSigningKey(signer: Pick<PreparedDeviceSigner, 'signingKeyId' | 'keyGeneration' | 'publicKeyBase64Url'>): OwnerSigningKey {
  if (signer.keyGeneration !== 1) throw new Error(t('初回管理者の署名鍵は第1世代に限ります。'))
  return { signingKeyId: signer.signingKeyId, publicKey: projectVerifiedEd25519Raw32(signer.publicKeyBase64Url), generation: 1 }
}

export async function ownerSigningFingerprint(publicKey: string): Promise<string> {
  const digest = await sha256Hex(fromBase64Url(publicKey))
  return digest.slice(0, 32).match(/.{4}/gu)!.join('-').toUpperCase()
}

export function createOwnerSigningCandidate(identity: VaultSession['identity'],
  signer: Pick<PreparedDeviceSigner, 'deviceId' | 'signingKeyId' | 'keyGeneration' | 'publicKeyBase64Url'>) {
  if (identity.role !== 'owner' || identity.userId !== identity.ownerUserId) throw new Error('OWNER_REQUIRED')
  return {
    format: 'key-vault-owner-signing-candidate', version: 1, organizationId: identity.organizationId,
    userId: identity.userId, deviceId: signer.deviceId, signingKey: projectOwnerSigningKey(signer),
  }
}

export type OwnerSigningCandidate = ReturnType<typeof createOwnerSigningCandidate>

export function parseOwnerRotationSigner(value: unknown, identity: VaultSession['identity']): VerifiedOwnerRotationSigner {
  const candidate = value as Partial<OwnerSigningCandidate> | undefined
  if (candidate?.format !== 'key-vault-owner-signing-candidate' || candidate.version !== 1 ||
      !candidate.signingKey || candidate.organizationId !== identity.organizationId ||
      candidate.userId !== identity.ownerUserId || typeof candidate.deviceId !== 'string') {
    throw new Error(t('この組織の管理者署名鍵の照合用ファイルを選んでください。'))
  }
  const signer = {
    organizationId: candidate.organizationId, ownerUserId: candidate.userId,
    deviceId: candidate.deviceId, keyId: candidate.signingKey.signingKeyId,
    generation: candidate.signingKey.generation, publicKey: candidate.signingKey.publicKey,
  }
  assertOwnerRotationSigner(signer, identity)
  return signer
}

export async function localBootstrapRotationSigner(
  setup: InitialSetupPackageV1, session: VaultSession,
): Promise<VerifiedOwnerRotationSigner | undefined> {
  const { ownerDeviceId, ownerSigningKey, organizationId, ownerUserId } = setup.bootstrap
  if (!ownerSigningKey || session.identity.role !== 'owner' ||
      await readBoundDeviceId(indexedDbDeviceLocalStore) !== ownerDeviceId) return undefined
  const local = createOwnerSigningCandidate(session.identity,
    await readDeviceSigningPublicKey(indexedDbDeviceLocalStore, ownerDeviceId))
  const signer = parseOwnerRotationSigner({
    format: local.format, version: local.version, organizationId, userId: ownerUserId,
    deviceId: ownerDeviceId, signingKey: ownerSigningKey,
  }, session.identity)
  if (!sameVaultRotationSigner(parseOwnerRotationSigner(local, session.identity), signer)) {
    throw new Error(t('初回設定とこの端末の管理者署名鍵が一致しません。'))
  }
  return signer
}

export interface InitialSetupPackageV1 {
  format: 'key-vault-xserver-bootstrap'
  version: 1
  createdAt: string
  syncBaseUrl: string
  bootstrap: {
    organizationId: string
    organizationName: string
    ownerUserId: string
    ownerEmail: string
    ownerDisplayName: string
    ownerDeviceId: string
    ownerDeviceName: string
    ownerDeviceToken: string
    encryptedManagementKey: WrappedSpaceKey
    ownerSigningKey?: OwnerSigningKey
  }
  serverEnvironment: {
    KV_BOOTSTRAP_ORGANIZATION_ID: string
    KV_BOOTSTRAP_ORGANIZATION_NAME: string
    KV_BOOTSTRAP_OWNER_USER_ID: string
    KV_BOOTSTRAP_OWNER_EMAIL: string
    KV_BOOTSTRAP_OWNER_NAME: string
    KV_BOOTSTRAP_OWNER_DEVICE_ID: string
    KV_BOOTSTRAP_OWNER_DEVICE_NAME: string
    KV_BOOTSTRAP_OWNER_TOKEN: string
    KV_BOOTSTRAP_MANAGEMENT_KEY_JSON: string
    KV_BOOTSTRAP_OWNER_SIGNING_KEY_JSON?: string
    KV_ALLOWED_ORIGINS: string
  }
}

function normalizedProfile(profile: BootstrapProfile): BootstrapProfile {
  const syncUrl = parseSyncUrl(profile.syncBaseUrl)
  if (syncUrl.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(syncUrl.hostname)) throw new Error(t('同期URLはHTTPSを使用してください。'))
  const origin = new URL(profile.allowedOrigin.trim()).origin
  if (!profile.organizationName.trim() || !profile.ownerDisplayName.trim() || !profile.ownerDeviceName.trim()) throw new Error(t('会社名、表示名、端末名を入力してください。'))
  if (!/^\S+@\S+\.\S+$/u.test(profile.ownerEmail.trim())) throw new Error(t('管理者のメールアドレスを確認してください。'))
  return { ...profile, organizationName: profile.organizationName.trim(), ownerEmail: profile.ownerEmail.trim(), ownerDisplayName: profile.ownerDisplayName.trim(), ownerDeviceName: profile.ownerDeviceName.trim(), syncBaseUrl: syncUrl.href.replace(/\/$/u, ''), allowedOrigin: origin }
}

export function buildInitialSetupPackage(metadata: StoredVaultMetadata, input: BootstrapProfile, deviceId: string = crypto.randomUUID(),
  deviceToken = toBase64Url(randomBytes(32)), ownerSigningKey?: OwnerSigningKey): InitialSetupPackageV1 {
  const profile = normalizedProfile(input)
  if (metadata.role !== 'owner' || metadata.userId !== metadata.ownerUserId || !metadata.wrappedManagementKey) {
    throw new Error(t('初回サーバー設定は管理者端末から作成してください。'))
  }
  if (deviceToken.length < 43) throw new Error(t('端末トークンの強度が不足しています。'))
  const bootstrap = {
    organizationId: metadata.organizationId, organizationName: profile.organizationName,
    ownerUserId: metadata.ownerUserId, ownerEmail: profile.ownerEmail, ownerDisplayName: profile.ownerDisplayName,
    ownerDeviceId: deviceId, ownerDeviceName: profile.ownerDeviceName, ownerDeviceToken: deviceToken,
    encryptedManagementKey: metadata.wrappedManagementKey,
    ...(ownerSigningKey ? { ownerSigningKey } : {}),
  }
  return {
    format: 'key-vault-xserver-bootstrap', version: 1, createdAt: new Date().toISOString(), syncBaseUrl: profile.syncBaseUrl,
    bootstrap,
    serverEnvironment: {
      KV_BOOTSTRAP_ORGANIZATION_ID: bootstrap.organizationId,
      KV_BOOTSTRAP_ORGANIZATION_NAME: bootstrap.organizationName,
      KV_BOOTSTRAP_OWNER_USER_ID: bootstrap.ownerUserId,
      KV_BOOTSTRAP_OWNER_EMAIL: bootstrap.ownerEmail,
      KV_BOOTSTRAP_OWNER_NAME: bootstrap.ownerDisplayName,
      KV_BOOTSTRAP_OWNER_DEVICE_ID: bootstrap.ownerDeviceId,
      KV_BOOTSTRAP_OWNER_DEVICE_NAME: bootstrap.ownerDeviceName,
      KV_BOOTSTRAP_OWNER_TOKEN: bootstrap.ownerDeviceToken,
      KV_BOOTSTRAP_MANAGEMENT_KEY_JSON: JSON.stringify(bootstrap.encryptedManagementKey),
      ...(ownerSigningKey ? { KV_BOOTSTRAP_OWNER_SIGNING_KEY_JSON: JSON.stringify(ownerSigningKey) } : {}),
      KV_ALLOWED_ORIGINS: profile.allowedOrigin,
    },
  }
}

export async function createInitialSetupPackage(profile: BootstrapProfile, session: VaultSession,
  stillUnlocked: () => boolean): Promise<InitialSetupPackageV1> {
  const normalized = normalizedProfile(profile)
  const { identity } = session
  if (!stillUnlocked() || identity.role !== 'owner' || identity.userId !== identity.ownerUserId) {
    throw new Error(t('解錠した管理者端末から初回サーバー設定を作成してください。'))
  }
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata || metadata.userId !== identity.userId || metadata.organizationId !== identity.organizationId ||
      metadata.role !== 'owner' || metadata.ownerUserId !== identity.ownerUserId || !metadata.wrappedManagementKey) {
    throw new Error(t('この金庫の暗号化された会社管理鍵情報が見つかりません。'))
  }
  const deviceId = await readBoundDeviceId(indexedDbDeviceLocalStore) ?? crypto.randomUUID()
  const holder = new VaultSignerHolder()
  try {
    const signer = await prepareDeviceSigner(holder, indexedDbDeviceLocalStore, session.personal.dek, deviceId, stillUnlocked)
    if (!stillUnlocked()) throw new Error(t('金庫を開き直してください。'))
    return buildInitialSetupPackage(metadata, normalized, deviceId, undefined, projectOwnerSigningKey(signer))
  } finally {
    holder.clear()
  }
}

export function validateInitialSetupPackage(value: unknown): InitialSetupPackageV1 {
  if (!value || typeof value !== 'object') throw new Error(t('同期の設定ファイルではありません。'))
  const candidate = value as Partial<InitialSetupPackageV1>
  if (candidate.format !== 'key-vault-xserver-bootstrap' || candidate.version !== 1 || !candidate.bootstrap || !candidate.serverEnvironment || !candidate.syncBaseUrl) throw new Error(t('設定ファイルの形式が正しくありません。'))
  if (typeof candidate.bootstrap.ownerDeviceToken !== 'string' || candidate.bootstrap.ownerDeviceToken.length < 43 || candidate.serverEnvironment.KV_BOOTSTRAP_OWNER_TOKEN !== candidate.bootstrap.ownerDeviceToken) throw new Error(t('端末トークンが正しくありません。'))
  if (candidate.serverEnvironment.KV_BOOTSTRAP_MANAGEMENT_KEY_JSON !== JSON.stringify(candidate.bootstrap.encryptedManagementKey)) throw new Error(t('会社管理鍵の暗号文が一致しません。'))
  const signingKey = candidate.bootstrap.ownerSigningKey
  const environmentKey = candidate.serverEnvironment.KV_BOOTSTRAP_OWNER_SIGNING_KEY_JSON
  if (signingKey !== undefined || environmentKey !== undefined) {
    if (!signingKey || Object.keys(signingKey).length !== 3 || !isIdentityUuid(signingKey.signingKeyId) ||
        signingKey.generation !== 1 || typeof signingKey.publicKey !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(signingKey.publicKey) ||
        toBase64Url(fromBase64Url(signingKey.publicKey)) !== signingKey.publicKey ||
        environmentKey !== JSON.stringify(signingKey) || !isIdentityUuid(candidate.bootstrap.ownerDeviceId) ||
        candidate.serverEnvironment.KV_BOOTSTRAP_OWNER_DEVICE_ID !== candidate.bootstrap.ownerDeviceId ||
        candidate.serverEnvironment.KV_BOOTSTRAP_ORGANIZATION_ID !== candidate.bootstrap.organizationId ||
        candidate.serverEnvironment.KV_BOOTSTRAP_OWNER_USER_ID !== candidate.bootstrap.ownerUserId) {
      throw new Error(t('初回管理者の署名鍵が設定内容と一致しません。'))
    }
  }
  return candidate as InitialSetupPackageV1
}

function downloadJson(value: InitialSetupPackageV1 | OwnerSigningCandidate, filename: string): void {
  const blobUrl = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }))
  const anchor = document.createElement('a')
  anchor.href = blobUrl
  anchor.download = filename
  anchor.click()
  URL.revokeObjectURL(blobUrl)
}

export function downloadInitialSetupPackage(value: InitialSetupPackageV1): void {
  downloadJson(value, `kagihub-server-setup-${value.bootstrap.ownerDeviceId.slice(0, 8)}.json`)
}

export function downloadOwnerSigningCandidate(value: OwnerSigningCandidate): void {
  downloadJson(value, `kagihub-owner-signing-${value.deviceId.slice(0, 8)}.json`)
}

// The text goes into an env file for Docker Compose, which does not join quoted pieces the way a shell does.
function envQuote(value: string): string {
  if (!value.includes("'")) return `'${value}'`
  return `"${value.replace(/[\\"$`]/gu, '\\$&')}"`
}

export function bootstrapEnvironmentText(value: InitialSetupPackageV1): string {
  return Object.entries(value.serverEnvironment).flatMap(([name, content]) => typeof content === 'string'
    ? [`${name}=${envQuote(content)}`] : []).join('\n')
}
