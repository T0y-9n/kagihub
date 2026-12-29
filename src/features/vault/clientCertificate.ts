import { invoke, isTauri } from '@tauri-apps/api/core'

export interface ClientCertificateInfo { subject: string; issuer: string; expiresAt: string; sha1Fingerprint: string }
const REMOVE_ON_LOCK_KEY = 'key-vault-client-certificate-remove-on-lock-v1'

export const clientCertificateDesktopAvailable = () => isTauri() && /Windows/i.test(navigator.userAgent)
export async function readRemoveCertificatesOnLock() {
  const legacyValue = localStorage.getItem(REMOVE_ON_LOCK_KEY)
  const legacy = legacyValue === 'true' ? true : legacyValue === 'false' ? false : null
  const enabled = await invoke<boolean>('client_certificate_remove_on_lock', { legacy })
  if (legacyValue !== null) localStorage.removeItem(REMOVE_ON_LOCK_KEY)
  return enabled
}
export const writeRemoveCertificatesOnLock = (enabled: boolean) => invoke<void>('client_certificate_set_remove_on_lock', { enabled })
export const readClientCertificate = (pfx: Uint8Array, password: string) => invoke<ClientCertificateInfo>('client_certificate_read', { pfx: [...pfx], password })
export const installClientCertificate = (pfx: Uint8Array, password: string) => invoke<ClientCertificateInfo>('client_certificate_install', { pfx: [...pfx], password })
export const removeClientCertificate = (sha1Fingerprint: string) => invoke<boolean>('client_certificate_remove', { sha1Fingerprint })
export const isClientCertificateInstalled = (sha1Fingerprint: string) => invoke<boolean>('client_certificate_is_installed', { sha1Fingerprint })
export async function removeSessionInstalledCertificates() {
  await readRemoveCertificatesOnLock()
  return invoke<number>('client_certificate_remove_session_installed')
}
