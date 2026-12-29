import type { VaultSettings } from '../../core/types'
import { generateEd25519OpenSshKey } from '../ssh/opensshKey'
import { installHostPinHeads, isInstallHostPublicKey, readInstallHostPins, type InstallHostPin } from './installHostPins'

export interface InstallClientKey {
  id: string
  hostPinId: string
  destination: string
  hostPublicKey: string
  publicKey: string
  privateKey: string
}

const idPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u

export async function createInstallClientKey(pin: InstallHostPin): Promise<InstallClientKey> {
  const material = await generateEd25519OpenSshKey('')
  return {
    id: crypto.randomUUID(),
    hostPinId: pin.id,
    destination: pin.destination,
    hostPublicKey: pin.publicKey,
    publicKey: material.publicKey,
    privateKey: material.privateKey,
  }
}

export function installClientKeySettings(keys: readonly InstallClientKey[]): VaultSettings {
  return { installClientKeys: [...keys] }
}

export function readInstallClientKeys(settings: VaultSettings): InstallClientKey[] {
  if (!Array.isArray(settings.installClientKeys)) return []
  return settings.installClientKeys.filter((key): key is InstallClientKey => (
    key && typeof key === 'object' &&
    typeof key.id === 'string' && idPattern.test(key.id) &&
    typeof key.hostPinId === 'string' && idPattern.test(key.hostPinId) &&
    typeof key.destination === 'string' && isInstallHostPublicKey(key.hostPublicKey) &&
    isInstallHostPublicKey(key.publicKey) && key.publicKey.startsWith('ssh-ed25519 ') &&
    typeof key.privateKey === 'string' && key.privateKey.length <= 1024 &&
    key.privateKey.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----')
  ))
}

export function isCurrentInstallHostPin(settings: VaultSettings, pin: InstallHostPin): boolean {
  const heads = installHostPinHeads(readInstallHostPins(settings.installHostPins), pin.destination)
  return heads.length === 1 && heads[0]?.id === pin.id && heads[0].publicKey === pin.publicKey
}

export function findInstallClientKey(settings: VaultSettings, pin: InstallHostPin): InstallClientKey | null {
  if (!isCurrentInstallHostPin(settings, pin)) return null
  const keys = readInstallClientKeys(settings).filter(key => (
    key.hostPinId === pin.id && key.destination === pin.destination && key.hostPublicKey === pin.publicKey
  ))
  // Concurrent enrollment requires an explicit choice before any key can sign.
  return keys.length === 1 ? keys[0]! : null
}
