import { describe, expect, it } from 'vitest'
import { sha256, toBase64Url, utf8 } from './encoding'
import { generateOrganizationManagementKey } from './crypto'
import { addAuthenticatedUseOnlyRoot, openUseOnlyTrustRegistry, recordUseOnlyDeviceRevocations, recordUseOnlyFillKeyGenerations,
  sealUseOnlyTrustRegistry } from './useOnlyTrustRegistry'

async function registry() {
  const organizationId = crypto.randomUUID()
  const userId = crypto.randomUUID()
  const signing = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
  const root = { organizationId, userId, deviceId: crypto.randomUUID(), signingGeneration: 1,
    signingPublicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', signing.publicKey))) }
  const data = { revision: 2, roots: [root], devices: [{ deviceId: root.deviceId,
    minimumSigningGeneration: 1, minimumFillKeyGeneration: 3, revoked: false }] }
  return { organizationId, data, omk: generateOrganizationManagementKey() }
}

describe('使うだけ共有の組織の信頼記録', () => {
  it('取消しを保存し、再受信しても世代や最低世代を巻き戻さない', async () => {
    const { organizationId, data } = await registry()
    const device = data.devices[0]
    const next = recordUseOnlyDeviceRevocations(organizationId, data, [device.deviceId])
    expect(next).toEqual({ ...data, revision: 3, devices: [{ ...device, revoked: true }] })
    expect(recordUseOnlyDeviceRevocations(organizationId, next, [device.deviceId])).toBe(next)
    expect(recordUseOnlyDeviceRevocations(organizationId, next, [])).toBe(next)
  })
  it('受け入れた自動入力鍵の最大世代を別の管理者端末に引き継ぐ', async () => {
    const { organizationId, data, omk } = await registry()
    const device = data.devices[0]
    const next = recordUseOnlyFillKeyGenerations(organizationId, data, [
      { device_id: device.deviceId, key_generation: 4 },
    ])
    const sealed = await sealUseOnlyTrustRegistry(organizationId, omk, next)
    const { registry: opened } = await openUseOnlyTrustRegistry(organizationId, omk.slice(), sealed)
    expect(opened).toEqual({ ...data, revision: data.revision + 1,
      devices: [{ ...device, minimumFillKeyGeneration: 4 }] })
    expect(recordUseOnlyFillKeyGenerations(organizationId, opened, [
      { device_id: device.deviceId, key_generation: 3 },
    ])).toBe(opened)
  })

  it('会社管理鍵から専用鍵を作り、管理者の端末へ同じ記録を届ける', async () => {
    const { organizationId, data, omk } = await registry()
    const sealed = await sealUseOnlyTrustRegistry(organizationId, omk, data)
    const opened = await openUseOnlyTrustRegistry(organizationId, omk.slice(), sealed)
    expect(opened.registry).toEqual(data)
    expect(opened.checkpoint.revision).toBe(2)
    expect(JSON.stringify(sealed)).not.toContain(data.roots[0].signingPublicKey)
    await expect(openUseOnlyTrustRegistry(organizationId, omk, sealed, opened.checkpoint)).resolves.toEqual(opened)
  })

  it('照合済みの根を一度だけ登録し、取消しと別の鍵による上書きを拒む', async () => {
    const { organizationId, data } = await registry()
    const [root] = data.roots
    const initial = addAuthenticatedUseOnlyRoot(organizationId, null, root)
    expect(initial).toMatchObject({ revision: 1, roots: [root] })
    expect(addAuthenticatedUseOnlyRoot(organizationId, initial, root)).toBe(initial)
    const nextRoot = { ...root, deviceId: crypto.randomUUID() }
    expect(addAuthenticatedUseOnlyRoot(organizationId, initial, nextRoot)).toMatchObject({
      revision: 2, roots: [root, nextRoot],
    })
    expect(() => addAuthenticatedUseOnlyRoot(organizationId, data, { ...root, signingGeneration: 2 })).toThrow()
    const revoked = { ...data, devices: [{ ...data.devices[0], revoked: true }] }
    expect(() => addAuthenticatedUseOnlyRoot(organizationId, revoked, root)).toThrow()
  })

  it('管理者の再照合は同じ端末の上位世代だけを受け入れる', async () => {
    const { organizationId, data } = await registry()
    const [root] = data.roots
    const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
    const rotated = { ...root, signingGeneration: 2,
      signingPublicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', key.publicKey))) }
    const next = addAuthenticatedUseOnlyRoot(organizationId, data, rotated, { allowSigningKeyRotation: true })
    expect(next).toEqual({ revision: 3, roots: [rotated],
      devices: [{ ...data.devices[0], minimumSigningGeneration: 2 }] })
    expect(addAuthenticatedUseOnlyRoot(organizationId, next, rotated, { allowSigningKeyRotation: true })).toBe(next)
    for (const invalid of [root, { ...rotated, signingPublicKey: root.signingPublicKey },
      { ...rotated, userId: crypto.randomUUID() }, { ...rotated, organizationId: crypto.randomUUID() }]) {
      expect(() => addAuthenticatedUseOnlyRoot(organizationId, next, invalid, { allowSigningKeyRotation: true })).toThrow()
    }
    const revoked = recordUseOnlyDeviceRevocations(organizationId, data, [root.deviceId])
    expect(() => addAuthenticatedUseOnlyRoot(organizationId, revoked, rotated, { allowSigningKeyRotation: true })).toThrow()
  })

  it('施錠で消去した会社管理鍵を使わない', async () => {
    const { organizationId, data, omk } = await registry()
    const sealed = await sealUseOnlyTrustRegistry(organizationId, omk, data)
    omk.fill(0)
    await expect(sealUseOnlyTrustRegistry(organizationId, omk, data)).rejects.toThrow('会社管理鍵を確認できません。')
    await expect(openUseOnlyTrustRegistry(organizationId, omk, sealed)).rejects.toThrow('会社管理鍵を確認できません。')
  })
  it('別組織・別の鍵・古い世代・同じ世代の違う記録を拒む', async () => {
    const { organizationId, data, omk } = await registry()
    const sealed = await sealUseOnlyTrustRegistry(organizationId, omk, data)
    const { checkpoint } = await openUseOnlyTrustRegistry(organizationId, omk, sealed)
    const old = await sealUseOnlyTrustRegistry(organizationId, omk, { ...data, revision: 1 })
    const conflict = await sealUseOnlyTrustRegistry(organizationId, omk,
      { ...data, devices: [{ ...data.devices[0], revoked: true }] })
    await expect(openUseOnlyTrustRegistry(organizationId, omk, old, checkpoint)).rejects.toThrow()
    await expect(openUseOnlyTrustRegistry(organizationId, omk, conflict, checkpoint)).rejects.toThrow()
    await expect(openUseOnlyTrustRegistry(crypto.randomUUID(), omk, sealed)).rejects.toThrow()
    await expect(openUseOnlyTrustRegistry(organizationId, generateOrganizationManagementKey(), sealed)).rejects.toThrow()
    const badCheckpoint = { ...checkpoint, digest: toBase64Url(await sha256(utf8('別の記録'))) }
    await expect(openUseOnlyTrustRegistry(organizationId, omk, sealed, badCheckpoint)).rejects.toThrow()
  })
})
