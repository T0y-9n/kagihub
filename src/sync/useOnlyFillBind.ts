// Unlock-time bind for Native fill: session file (desktop) + public fill-key registration.
import { invoke, isTauri } from '@tauri-apps/api/core'
import { signWithEnrolledDeviceKey } from '../core/deviceSigningKey'
import { recipientFillKeyProofBytes } from '../core/useOnlyRecipientTrust'
import { indexedDbDeviceLocalStore } from '../storage/deviceLocalStore'
import type { VaultSession } from '../storage/vaultPersistence'
import { listOwnDevices } from './ownerAdministration'
import { requestFillKeyPublic } from '../integrations/browserExtension'
import { readVaultSyncConfig } from './vaultSync'
import { FillSessionKeeper } from './fillSessionKeeper'
import { getOwnDeviceFillKey, registerDeviceFillKey } from './useOnlySync'

interface FillSessionSource {
  device_id: string
  user_id: string
  sync_base_url: string
  device_token: string
}

const fillSession = new FillSessionKeeper<FillSessionSource>(async (source, expiresAt) => {
  await invoke('write_fill_session', { session: { schema_version: 1, ...source, expires_at: expiresAt } })
}, 5 * 60 * 1000, 15 * 60 * 1000)

export async function bindUseOnlyFillOnUnlock(session: VaultSession): Promise<void> {
  let deviceId: string | undefined
  const load = async (): Promise<FillSessionSource | null> => {
    const config = await readVaultSyncConfig(session)
    if (!config) return null
    deviceId ??= (await listOwnDevices(session)).find((device) => device.current && device.revokedAt === null)?.id
    return deviceId === undefined ? null
      : { device_id: deviceId, user_id: session.identity.userId, sync_base_url: config.baseUrl, device_token: config.deviceToken }
  }
  if (isTauri()) {
    if (!await fillSession.start(load)) return
  } else await load()
  if (deviceId === undefined) return
  const currentDeviceId: string = deviceId
  const key = isTauri()
    ? await invoke<{ device_fill_key_id: string; public_key_base64url: string }>('fill_key_public')
    : await requestFillKeyPublic()
  if (!key) return
  const existing = await getOwnDeviceFillKey(session).catch(() => null)
  const sameKey = existing?.device_fill_key_id === key.device_fill_key_id
  const fillKey = {
    device_id: currentDeviceId,
    device_fill_key_id: key.device_fill_key_id,
    key_generation: sameKey ? existing.key_generation : (existing?.key_generation ?? 0) + 1,
    public_key_base64url: key.public_key_base64url,
  }
  const signFillKey = () => signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, currentDeviceId,
    recipientFillKeyProofBytes(session.identity.organizationId, session.identity.userId, fillKey))
  let signature = await signFillKey()
  if (sameKey) {
    if (!signature || signature === existing.signature) return
    if (existing.signature) {
      fillKey.key_generation += 1
      signature = await signFillKey()
      if (!signature) return
    }
  }
  await registerDeviceFillKey(session, currentDeviceId, {
    operation_id: crypto.randomUUID(),
    device_fill_key_id: fillKey.device_fill_key_id,
    key_generation: fillKey.key_generation,
    algorithm: 'ECDH-P256',
    public_key_base64url: fillKey.public_key_base64url,
    ...(signature ? { signature } : {}),
  })
}

export async function unbindUseOnlyFillOnLock(): Promise<void> {
  fillSession.stop()
  if (!isTauri()) return
  try { await invoke('clear_fill_session') }
  catch { /* lock must still succeed */ }
}
