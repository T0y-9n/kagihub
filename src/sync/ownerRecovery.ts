import { decryptVaultEnvelope, unwrapSpaceKey, type VaultEnvelope } from '../core'
import type { VaultEntry } from '../features/vault/types'
import { unlockLocalManagementKey, viewEntriesFromDocument, type VaultSession } from '../storage/vaultPersistence'
import { readVaultSyncConfig } from './vaultSync'
import { t } from '../i18n/translate.ts'
import { requestSignal, VAULT_TRANSFER_TIMEOUT_MS } from './requestTimeout'

export interface OwnerManagedUser {
  id: string
  displayName: string
  email: string
  role: 'owner' | 'manager' | 'member'
  status: 'invited' | 'active' | 'suspended'
  createdAt: string
}

interface OwnerPersonalSpaceResponse {
  id: string
  kind: 'personal'
  ownerUserId: string
  revision: number
  envelope: VaultEnvelope
  payloadHash: string
}

function apiEndpoint(baseUrl: string, path: string): string {
  const base = baseUrl.replace(/\/$/u, '')
  const apiRoot = base.endsWith('/api') ? base : `${base}/api`
  return `${apiRoot}/v1${path}`
}

async function ownerFetch(session: VaultSession, path: string): Promise<Response> {
  if (session.identity.role !== 'owner' || session.identity.userId !== session.identity.ownerUserId) throw new Error(t('管理者端末でのみ操作できます。'))
  const config = await readVaultSyncConfig(session)
  if (!config) throw new Error(t('同期サーバーを先に設定してください。'))
  const response = await fetch(apiEndpoint(config.baseUrl, path), {
    headers: { Accept: 'application/json', Authorization: `Bearer ${config.deviceToken}` },
    signal: requestSignal(null, VAULT_TRANSFER_TIMEOUT_MS),
  })
  if (!response.ok) throw new Error(response.status === 401 ? t('管理者端末の認証に失敗しました。') : t('管理者用データを取得できませんでした ({status})', { status: response.status }))
  return response
}

export async function listOwnerManagedUsers(session: VaultSession): Promise<OwnerManagedUser[]> {
  const body = await (await ownerFetch(session, '/owner/users')).json() as { users?: unknown }
  if (!Array.isArray(body.users)) throw new Error(t('利用者一覧の形式が正しくありません。'))
  return body.users.map((value) => {
    if (!value || typeof value !== 'object') throw new Error(t('利用者一覧の形式が正しくありません。'))
    const user = value as Partial<OwnerManagedUser>
    if (!user.id || !user.displayName || !user.email || !user.createdAt
      || !['owner', 'manager', 'member'].includes(String(user.role))
      || !['invited', 'active', 'suspended'].includes(String(user.status))) throw new Error(t('利用者一覧の形式が正しくありません。'))
    return user as OwnerManagedUser
  })
}

export async function unlockManagedPersonalSpace(
  session: VaultSession,
  targetUserId: string,
  passphrase: string,
  keyFileValue: unknown,
): Promise<{ revision: number; entries: VaultEntry[] }> {
  const remote = await readManagedPersonalSpace(session, targetUserId)
  const managementWrap = remote.envelope.wrappedKeys.find((key) =>
    key.recipientType === 'organization-management' && key.recipientId === session.identity.organizationId)
  if (!managementWrap) throw new Error(t('会社管理鍵用の暗号ラップがありません。'))
  const omk = await unlockLocalManagementKey(passphrase, keyFileValue)
  let dek: Uint8Array | undefined
  try {
    dek = await unwrapSpaceKey(managementWrap, omk, remote.envelope.vaultId)
    const document = await decryptVaultEnvelope(remote.envelope, dek)
    return { revision: remote.revision, entries: viewEntriesFromDocument(document, 'personal') }
  } finally {
    omk.fill(0)
    dek?.fill(0)
  }
}

export async function readManagedPersonalSpace(session: VaultSession, targetUserId: string): Promise<OwnerPersonalSpaceResponse> {
  const response = await ownerFetch(session, `/owner/users/${encodeURIComponent(targetUserId)}/personal-space`)
  const remote = await response.json() as Partial<OwnerPersonalSpaceResponse>
  if (remote.kind !== 'personal' || remote.ownerUserId !== targetUserId || !remote.id
    || !Number.isSafeInteger(remote.revision) || !remote.envelope
    || remote.envelope.format !== 'key-vault-envelope' || remote.envelope.spaceId !== remote.id) {
    throw new Error(t('個人領域の暗号文形式が正しくありません。'))
  }
  return remote as OwnerPersonalSpaceResponse
}
