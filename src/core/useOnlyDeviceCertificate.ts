import { fromBase64Url, toBase64Url, utf8 } from './encoding'
import { isIdentityUuid } from './identityUuid'
import { verifyUseOnlyDeviceSignature } from './useOnlyRecipientTrust'

export interface UseOnlyDeviceIdentity {
  organizationId: string
  userId: string
  deviceId: string
  signingGeneration: number
  signingPublicKey: string
}

export interface UseOnlyDeviceCertificate extends UseOnlyDeviceIdentity {
  transferId: string
  issuerDeviceId: string
  issuerSigningGeneration: number
  signature: string
}

interface UseOnlyDeviceState {
  minimumSigningGeneration: number
  revoked: boolean
}

const MAX_CERTIFICATES = 32
const MAX_RETURNED_CERTIFICATES = 512

function usableIdentity(
  identity: UseOnlyDeviceIdentity,
  state: UseOnlyDeviceState | undefined,
): boolean {
  if (!isIdentityUuid(identity.deviceId) || !Number.isSafeInteger(identity.signingGeneration) ||
      identity.signingGeneration < 1 || identity.signingGeneration < (state?.minimumSigningGeneration ?? 1) ||
      state?.revoked || typeof identity.signingPublicKey !== 'string' || identity.signingPublicKey.length !== 43) return false
  try {
    const key = fromBase64Url(identity.signingPublicKey)
    return key.length === 32 && toBase64Url(key) === identity.signingPublicKey
  } catch {
    return false
  }
}

export function useOnlyDeviceCertificateBytes(certificate: Omit<UseOnlyDeviceCertificate, 'signature'>): Uint8Array {
  return utf8(JSON.stringify([
    'key-vault/use-only-device-certificate/v1', certificate.organizationId, certificate.userId, certificate.transferId,
    certificate.issuerDeviceId, certificate.issuerSigningGeneration, certificate.deviceId,
    certificate.signingGeneration, certificate.signingPublicKey,
  ]))
}

/** The root must come from a locally authenticated enrollment, never from the certificate list. */
export async function verifyUseOnlyDeviceChain(input: {
  root: UseOnlyDeviceIdentity
  certificates: readonly UseOnlyDeviceCertificate[]
  deviceState: ReadonlyMap<string, UseOnlyDeviceState>
}): Promise<UseOnlyDeviceIdentity | null> {
  const { root, certificates, deviceState } = input
  if (!isIdentityUuid(root.organizationId) || !isIdentityUuid(root.userId) || certificates.length > MAX_CERTIFICATES ||
      !usableIdentity(root, deviceState.get(root.deviceId))) return null
  let issuer = root
  const visited = new Set([root.deviceId])
  for (const certificate of certificates) {
    if (certificate.organizationId !== root.organizationId || certificate.userId !== root.userId ||
        certificate.issuerDeviceId !== issuer.deviceId || certificate.issuerSigningGeneration !== issuer.signingGeneration ||
        !isIdentityUuid(certificate.transferId) || visited.has(certificate.deviceId) ||
        !usableIdentity(certificate, deviceState.get(certificate.deviceId)) ||
        !await verifyUseOnlyDeviceSignature(issuer.signingPublicKey, useOnlyDeviceCertificateBytes(certificate), certificate.signature)) return null
    const { organizationId, userId, deviceId, signingGeneration, signingPublicKey } = certificate
    issuer = { organizationId, userId, deviceId, signingGeneration, signingPublicKey }
    visited.add(deviceId)
  }
  return issuer
}

/** Finds each device's path to a confirmed root without relying on server order. */
export async function resolveUseOnlyDeviceChains(
  roots: readonly UseOnlyDeviceIdentity[],
  unverified: readonly unknown[],
  deviceState: ReadonlyMap<string, UseOnlyDeviceState>,
): Promise<UseOnlyDeviceIdentity[]> {
  const verifiedRoots = roots.filter((root) => usableIdentity(root, deviceState.get(root.deviceId)))
  if (unverified.length > MAX_RETURNED_CERTIFICATES || verifiedRoots.length === 0) return verifiedRoots

  const rootByDevice = new Map(verifiedRoots.map((root) => [root.deviceId, root]))
  const certificates = new Map<string, UseOnlyDeviceCertificate | null>()
  for (const value of unverified) {
    if (typeof value !== 'object' || value === null) continue
    const certificate = value as UseOnlyDeviceCertificate
    if (certificate.organizationId !== roots[0].organizationId || certificate.userId !== roots[0].userId ||
        !isIdentityUuid(certificate.deviceId) || rootByDevice.has(certificate.deviceId)) continue
    certificates.set(certificate.deviceId, certificates.has(certificate.deviceId) ? null : certificate)
  }

  const verified = [...verifiedRoots]
  for (const deviceId of certificates.keys()) {
    const path: UseOnlyDeviceCertificate[] = []
    const visited = new Set<string>()
    let current = deviceId
    while (!rootByDevice.has(current) && path.length < MAX_CERTIFICATES && !visited.has(current)) {
      const certificate = certificates.get(current)
      if (!certificate || !isIdentityUuid(certificate.issuerDeviceId)) break
      visited.add(current)
      path.push(certificate)
      current = certificate.issuerDeviceId
    }
    const root = rootByDevice.get(current)
    if (!root) continue
    const result = await verifyUseOnlyDeviceChain({ root, certificates: path.reverse(), deviceState })
    if (result) verified.push(result)
  }
  return verified
}
