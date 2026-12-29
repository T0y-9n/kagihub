import { describe, expect, it } from 'vitest'
import { toBase64Url, utf8 } from './encoding'
import * as certificatesApi from './useOnlyDeviceCertificate'
const { verifyUseOnlyDeviceChain } = certificatesApi

async function signingDevice() {
  const keys = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
  return {
    deviceId: crypto.randomUUID(), signingGeneration: 1,
    signingPublicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey))),
    privateKey: keys.privateKey,
  }
}

async function chain() {
  const [root, child, last] = await Promise.all([signingDevice(), signingDevice(), signingDevice()])
  const sameUser = { organizationId: crypto.randomUUID(), userId: crypto.randomUUID() }
  const rootRecord = { ...sameUser, deviceId: root.deviceId, signingGeneration: root.signingGeneration,
    signingPublicKey: root.signingPublicKey }
  const certificates = await Promise.all([[root, child], [child, last]].map(async ([issuer, subject]) => {
    const proof = { ...sameUser, transferId: crypto.randomUUID(),
      issuerDeviceId: issuer.deviceId, issuerSigningGeneration: issuer.signingGeneration,
      deviceId: subject.deviceId, signingGeneration: subject.signingGeneration, signingPublicKey: subject.signingPublicKey }
    const message = utf8(JSON.stringify(['key-vault/use-only-device-certificate/v1', proof.organizationId,
      proof.userId, proof.transferId, proof.issuerDeviceId, proof.issuerSigningGeneration,
      proof.deviceId, proof.signingGeneration, proof.signingPublicKey]))
    return { ...proof, signature: toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519', issuer.privateKey, message as BufferSource))) }
  }))
  return { ...sameUser, root: rootRecord, certificates, child, last }
}

describe('使うだけ共有の端末証明', () => {
  it('一覧の順によらず根までたどり、証明が競合する端末とその先を保留する', async () => {
    const { root, certificates, child, last } = await chain()
    const ids = (devices: { deviceId: string }[]) => devices.map((device) => device.deviceId)
    const resolve = (provided: readonly unknown[]) =>
      certificatesApi.resolveUseOnlyDeviceChains([root], provided, new Map())
    expect(ids(await resolve([certificates[1], undefined, certificates[0]]))).toEqual(
      expect.arrayContaining([root.deviceId, child.deviceId, last.deviceId]))
    expect(ids(await resolve([certificates[1], { ...certificates[0], signingPublicKey: last.signingPublicKey }, certificates[0]])))
      .toEqual([root.deviceId])
    expect(ids(await resolve([certificates[1]]))).toEqual([root.deviceId])
  })
  it('同じ利用者の照合済み端末から新しい端末まで署名を順に確かめる', async () => {
    const { root, certificates, last } = await chain()
    await expect(verifyUseOnlyDeviceChain({ root, certificates, deviceState: new Map() }))
      .resolves.toEqual({ organizationId: root.organizationId, userId: root.userId, deviceId: last.deviceId,
        signingGeneration: last.signingGeneration, signingPublicKey: last.signingPublicKey })
  })

  it('本人・証明の順・世代・取消しのいずれかが合わなければ鍵を信頼しない', async () => {
    const { root, certificates, child } = await chain()
    const input = { root, certificates, deviceState: new Map() }
    for (const invalid of [
      { ...input, root: { ...root, userId: crypto.randomUUID() } },
      { ...input, certificates: [certificates[1], certificates[0]] },
      { ...input, certificates: [{ ...certificates[0], transferId: crypto.randomUUID() }, certificates[1]] },
      { ...input, deviceState: new Map([[child.deviceId, { minimumSigningGeneration: 2, revoked: false }]]) },
      { ...input, deviceState: new Map([[root.deviceId, { minimumSigningGeneration: 1, revoked: true }]]) },
    ]) {
      await expect(verifyUseOnlyDeviceChain(invalid)).resolves.toBeNull()
    }
  })
})
