import { invoke, isTauri } from '@tauri-apps/api/core'

const TOKEN = /^[A-Za-z0-9_-]{43}$/u
const APP_ID = /^[a-z0-9][a-z0-9-]{0,63}$/u
const SHA256 = /^[a-f0-9]{64}$/u

export interface PendingAppPairing {
  pairingId: string
  appId: string
  displayName: string
  binaryPath: string
  binarySha256: string
  expiresAt: number
  /** The number the app shows. Absent when the app cannot show one. */
  code?: string
}

export function parsePendingAppPairing(value: unknown, now = Date.now()): PendingAppPairing | null {
  if (!value || typeof value !== 'object') return null
  const item = value as Record<string, unknown>
  if (typeof item.pairingId !== 'string' || !TOKEN.test(item.pairingId)) return null
  if (typeof item.appId !== 'string' || !APP_ID.test(item.appId)) return null
  if (typeof item.displayName !== 'string' || item.displayName.length < 1 || item.displayName.length > 80) return null
  if (typeof item.binaryPath !== 'string' || item.binaryPath.length < 1 || item.binaryPath.length > 1024) return null
  if (typeof item.binarySha256 !== 'string' || !SHA256.test(item.binarySha256)) return null
  if (typeof item.expiresAt !== 'number' || !Number.isFinite(item.expiresAt) || item.expiresAt <= now) return null
  return {
    pairingId: item.pairingId,
    appId: item.appId,
    displayName: item.displayName,
    binaryPath: item.binaryPath,
    binarySha256: item.binarySha256,
    expiresAt: item.expiresAt,
    ...(typeof item.code === 'string' && /^[0-9]{6}$/u.test(item.code) ? { code: item.code } : {}),
  }
}

// The desktop pairs with its own broker as this app and approves that request itself (signing_bridge.rs,
// repair_stale_pairing), e.g. after an update changes its executable hash. A person never decides it.
const DESKTOP_APP_ID = 'key-vault-desktop'

/** The pending pairings a person is asked about: readable ones, without the desktop's own. */
export function pairingsForPerson(raw: unknown[], now = Date.now()): PendingAppPairing[] {
  return raw.map((item) => parsePendingAppPairing(item, now))
    .filter((item): item is PendingAppPairing => item !== null && item.appId !== DESKTOP_APP_ID)
}

export async function pendingDesktopAppPairings(): Promise<PendingAppPairing[]> {
  if (!isTauri()) return []
  return pairingsForPerson(await invoke<unknown[]>('app_pairing_pending'))
}

export async function decideDesktopAppPairing(pairingId: string, approve: boolean): Promise<boolean> {
  if (!isTauri()) throw new Error('DESKTOP_REQUIRED')
  return invoke<boolean>('app_pairing_decide', { pairingId, approve })
}
