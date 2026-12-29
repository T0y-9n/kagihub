import assert from 'node:assert/strict'
import { createHash, createPublicKey, randomBytes, randomUUID, verify } from 'node:crypto'
import { startBroker, startReceiver } from '../broker/test/handoff-harness'
import { signAppMessage } from '../src/features/security/appSignature'
import { candidatesForPending, publicHandoffChoices } from '../src/integrations/desktopAppHandoff'

// The peer of the Rust delivery test: a real broker, a real app receiver and the shipping signer.
// The pipe carries only throwaway test data; the installed vault is never opened.
const deadline = setTimeout(() => { process.stderr.write('Signature fixture timed out\n'); process.exit(1) }, 20000)
const mode = process.argv[2] ?? 'signature'
const appId = 'sample-app'
const message = '注文 42 を確定する\n合計 1,200 円'
const token = randomBytes(32).toString('base64url')
const deliveryKey = randomBytes(32)
const broker = await startBroker(token, `chrome-extension://${'e'.repeat(32)}`)
const receiver = await startReceiver(deliveryKey, 'protected', appId)
try {
  const requestId = randomUUID()
  const expiresAt = Date.now() + 60_000
  assert.equal((await broker.call('local', 'POST', '/v1/apps/register', { appId, displayName: 'Sample', expiresAt, deliveryProtocol: 2,
    deliverUrl: `http://127.0.0.1:${receiver.port}/v1/keyvault/deliver`, deliverKeyB64: deliveryKey.toString('base64url') })).status, 200)
  const asked = await broker.call('local', 'POST', `/v1/apps/${appId}/handoff`, mode === 'credential-request'
    ? { requestId, purpose: 'mail_account', match: { email: ['fixture', 'example.test'].join('@'), hosts: [] }, expiresAt }
    : { requestId, purpose: 'app_signature', message, expiresAt })
  assert.equal(asked.status, 202)
  const { handoffId } = asked.body as { handoffId: string }
  const [item] = ((await broker.call('local', 'GET', '/v1/apps/pending')).body as { handoffs: unknown[] }).handoffs
  const found = candidatesForPending([], item)
  assert.ok(found)
  if (mode !== 'credential-request') {
    assert.equal(found.handoff.message, message)
    assert.equal(publicHandoffChoices(found.handoff, found.candidates).candidates.length, 1)
  }
  const signature = await signAppMessage({ personalDek: Uint8Array.from(randomBytes(32)), appId, requestId,
    message: mode === 'other-text' ? '別の文' : message, now: Date.now() })
  process.stdout.write(JSON.stringify({ port: broker.port, token,
    command: { appId, handoffId, requestId, ...(mode === 'credential' ? {} : { signature }) } }) + '\n')
  for await (const _ of process.stdin) { /* Rust closes the pipe after the delivery. */ }
  const after = (await broker.call('local', 'GET', `/v1/apps/${appId}/handoff/${handoffId}`)).body as { state: string }
  assert.equal(receiver.rejected, 0)
  if (mode !== 'signature') {
    assert.deepEqual(receiver.accepted, [])
    assert.equal(after.state, mode === 'declined' ? 'DENIED' : 'PENDING_LOCAL_APPROVAL')
  } else {
    assert.equal(after.state, 'DELIVERED')
    const body = JSON.parse(receiver.bodies[0]!) as { signature: typeof signature }
    assert.deepEqual(body, { requestId, handoffId, purpose: 'app_signature', signature })
    // The check the README tells an app to make.
    const digest = createHash('sha256').update(message, 'utf8').digest('hex')
    const signed = Buffer.from(['key-vault-app-signature-v1', appId, requestId, body.signature.signedAt, digest, ''].join('\n'), 'utf8')
    const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: body.signature.publicKey }, format: 'jwk' })
    assert.ok(verify(null, signed, key, Buffer.from(body.signature.value, 'base64url')))
  }
} finally {
  clearTimeout(deadline)
  receiver.server.close()
  await broker.close()
}
