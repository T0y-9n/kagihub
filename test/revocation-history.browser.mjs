import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

async function verifyCheckpointStorage(organizationId) {
  const { readRevocationHistoryHead, storeRevocationHistoryHead } = await import('/src/storage/encryptedVaultStore.ts')
  const makeHead = (revision, character) => ({ organizationId, revision, hash: character.repeat(64) })
  const first = makeHead(1, 'a')
  const next = makeHead(2, 'b')
  const fork = makeHead(3, 'c')
  await storeRevocationHistoryHead(null, first)
  await storeRevocationHistoryHead(first, next)
  const stale = await storeRevocationHistoryHead(first, fork).then(() => false, () => true)
  const forkAtSameRevision = await storeRevocationHistoryHead(next, makeHead(2, 'c')).then(() => false, () => true)
  const rollback = await storeRevocationHistoryHead(next, first).then(() => false, () => true)
  const head = await readRevocationHistoryHead(organizationId)
  const { VaultSignerHolder } = await import('/src/core/deviceIdentity.ts')
  const { prepareDeviceSigner, replaceRecoveredDeviceSigner } = await import('/src/core/deviceSigningKey.ts')
  const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
  const personalDek = crypto.getRandomValues(new Uint8Array(32))
  const oldId = crypto.randomUUID()
  const replacementId = crypto.randomUUID()
  const holder = new VaultSignerHolder()
  const old = await prepareDeviceSigner(holder, indexedDbDeviceLocalStore, personalDek, oldId)
  holder.clear()
  await replaceRecoveredDeviceSigner(indexedDbDeviceLocalStore, personalDek, oldId, replacementId)
  await replaceRecoveredDeviceSigner(indexedDbDeviceLocalStore, personalDek, oldId, replacementId)
  const replacement = await prepareDeviceSigner(holder, indexedDbDeviceLocalStore, personalDek, replacementId)
  holder.clear()
  const newSigner = replacement.deviceId === replacementId && replacement.publicKeyBase64Url !== old.publicKeyBase64Url
    && replacement.unlockEpoch > old.unlockEpoch && replacement.keyGeneration === 1
  return { head, stale, forkAtSameRevision, rollback, newSigner }
}

async function verifyRecoveryProof(organizationId) {
  const { deriveOwnerRecoveryPublicKey, generateEmergencyAccessCode, ownerRecoveryProofBytes, signOwnerRecoveryProof } =
    await import('/src/features/security/emergencyAccessCode.ts')
  const { verifyUseOnlyDeviceSignature } = await import('/src/core/useOnlyRecipientTrust.ts')
  const { toBase64Url } = await import('/src/core/encoding.ts')
  const newSigner = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
  const proof = {
    organizationId, userId: crypto.randomUUID(), deviceId: crypto.randomUUID(), signingKeyId: crypto.randomUUID(),
    previousDeviceId: crypto.randomUUID(), previousSigningKeyId: crypto.randomUUID(),
    publicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', newSigner.publicKey))),
    previousRevision: 2, previousHash: 'a'.repeat(64),
  }
  const code = generateEmergencyAccessCode()
  const publicKey = await deriveOwnerRecoveryPublicKey(code, organizationId, proof.userId)
  const signature = await signOwnerRecoveryProof(code, proof)
  return await verifyUseOnlyDeviceSignature(publicKey, ownerRecoveryProofBytes(proof), signature) &&
    !await verifyUseOnlyDeviceSignature(publicKey, ownerRecoveryProofBytes({ ...proof, previousRevision: 1 }), signature)
}

test('失効履歴の確認済みの版を端末に保存し、古い状態からの書き込みを拒否する', { timeout: 60_000 }, async (t) => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  t.after(() => server.close())
  await server.listen()
  const clients = []
  const browser = await launchChromium({ profilePrefix: 'kv-revocation-head-', clients, headless: true, withExtension: false })
  t.after(async () => {
    for (const client of clients) client.close()
    await browser.shutdown()
  })
  const page = await attach(await openTarget(browser.debugPort, 'about:blank'), clients, ['Runtime', 'Page'])
  const url = `http://127.0.0.1:${port}/robots.txt`
  const navigate = await page.send('Page.navigate', { url })
  assert.equal(navigate.errorText, undefined)
  const ready = () => retry(() => evaluate(page, `location.href === ${JSON.stringify(url)} && document.readyState === 'complete'`),
    '失効履歴試験のページを読み込む', 15_000)
  await ready()
  const organizationId = crypto.randomUUID()
  const expected = { organizationId, revision: 2, hash: 'b'.repeat(64) }
  assert.deepEqual(await evaluate(page, `(${verifyCheckpointStorage.toString()})(${JSON.stringify(organizationId)})`),
    { head: expected, stale: true, forkAtSameRevision: true, rollback: true, newSigner: true })
  await page.send('Page.reload')
  await ready()
  const readSavedHead = async (id) => {
    const { readRevocationHistoryHead } = await import('/src/storage/encryptedVaultStore.ts')
    return readRevocationHistoryHead(id)
  }
  assert.deepEqual(await evaluate(page, `(${readSavedHead.toString()})(${JSON.stringify(organizationId)})`), expected)
  assert.equal(await evaluate(page, `(${verifyRecoveryProof.toString()})(${JSON.stringify(organizationId)})`), true)
})
