import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { startBroker, startReceiver } from '../broker/test/handoff-harness'
import { draftToEntry } from '../src/features/vault/entryDraft'
import { candidatesForPending, credentialDeliveryArguments, publicHandoffChoices, resolveHandoffSelection,
  shouldAutoDeliverHandoff } from '../src/integrations/desktopAppHandoff'

// This private pipe carries only ephemeral test data to the Rust test. Neither server uses the installed vault.
const deadline = setTimeout(() => { process.stderr.write('Desktop handoff fixture timed out\n'); process.exit(1) }, 20000)
const token = randomBytes(32).toString('base64url')
const deliveryKey = randomBytes(32)
const mode = process.argv[2] ?? 'legacy'
const broker = await startBroker(token, `chrome-extension://${'e'.repeat(32)}`)
const receiver = await startReceiver(deliveryKey, mode)
try {
  const appId = 'mail-thunder'
  const requestId = randomUUID()
  const address = ['fixture', 'example.test'].join('@')
  const expiresAt = Date.now() + 60_000
  const registration = await broker.call('local', 'POST', '/v1/apps/register', { appId, displayName: 'Mail-Thunder',
    deliverUrl: `http://127.0.0.1:${receiver.port}/v1/keyvault/deliver`, deliverKeyB64: deliveryKey.toString('base64url'), expiresAt,
    ...(mode === 'legacy' ? {} : { deliveryProtocol: 2 }) })
  assert.equal(registration.status, 200)
  const request = await broker.call('local', 'POST', `/v1/apps/${appId}/handoff`, { requestId,
    purpose: 'mail_account_provision', match: { email: address, hosts: ['api.xserver.ne.jp', 'example.test'] }, expiresAt })
  assert.equal(request.status, 202)
  const { handoffId } = request.body as { handoffId: string }
  const statusPath = `/v1/apps/${appId}/handoff/${handoffId}`
  const resultStatuses: number[] = []
  broker.server.on('request', (incoming, response) => {
    if (incoming.method !== 'POST' || incoming.url !== `${statusPath}/result`) return
    // Leave the request body for the broker's signature check after pairing is ready.
    response.once('finish', () => {
      resultStatuses.push(response.statusCode)
    })
  })
  const pending = await broker.call('local', 'GET', '/v1/apps/pending')
  assert.equal(pending.status, 200)
  const [item] = (pending.body as { handoffs: unknown[] }).handoffs

  function login(title: string, username: string, password: string, url: string) {
    return draftToEntry({ kind: 'login', title, username, password, url, space: 'personal',
      parentId: null, description: '', ownerLabel: '', environment: 'local', tags: '', favorite: false })
  }
  const mailbox = login('メール項目', address, 'fixture-mail-password', 'https://mail.example.test/path?q=private')
  const key = login('プロバイダーの鍵', 'fixture-server', 'fixture-api-key', 'https://api.xserver.ne.jp/')
  const other = login('別の鍵', '', 'fixture-unrelated', 'https://api.xserver.ne.jp.other.test/')
  const candidates = () => {
    const result = candidatesForPending([key, mailbox, other], item)
    assert.ok(result)
    return result
  }
  const displayed = candidates()
  const { handoff } = displayed
  const visible = publicHandoffChoices(handoff, displayed.candidates)
  assert.deepEqual(visible.candidates.map(c => c.title), ['メール項目'])
  assert.deepEqual(visible.apiCandidates?.map(c => c.title), ['プロバイダーの鍵'])
  for (const value of [address, 'fixture-server', 'fixture-mail-password', 'fixture-api-key']) {
    assert.ok(!JSON.stringify(visible).includes(value))
  }
  const mailboxId = visible.candidates[0]!.id
  const apiId = visible.apiCandidates![0]!.id
  assert.equal(shouldAutoDeliverHandoff(handoff, 1), false)
  assert.equal(resolveHandoffSelection(handoff, displayed.candidates, candidates().candidates, mailboxId).state, 'missing')
  key.fields.find(field => field.purpose === 'password')!.value = 'fixture-updated-key'
  const refreshed = candidates().candidates
  assert.equal(resolveHandoffSelection(handoff, displayed.candidates, refreshed, mailboxId, apiId).state, 'changed')
  assert.deepEqual(resultStatuses, [])
  assert.equal(receiver.accepted.length, 0)
  const before = (await broker.call('local', 'GET', statusPath)).body as { state: string }
  assert.equal(before.state, 'PENDING_LOCAL_APPROVAL')

  const choice = resolveHandoffSelection(handoff, refreshed, candidates().candidates, mailboxId, apiId)
  assert.equal(choice.state, 'ready')
  const command = credentialDeliveryArguments(handoff, choice.selected, choice.api)
  process.stdout.write(JSON.stringify({ port: broker.port, token, command }) + '\n')
  for await (const _ of process.stdin) { /* Rust closes the pipe after the actual delivery. */ }
  assert.deepEqual(resultStatuses, mode === 'omitted-version' ? [409] : mode === 'legacy' ? [204] : [200, 204])
  const after = (await broker.call('local', 'GET', statusPath)).body as { state: string; errorCode: string | null }
  assert.equal(receiver.rejected, 0)
  if (mode === 'omitted-version' || mode === 'legacy') {
    assert.equal(after.state, mode === 'legacy' ? 'DENIED' : 'PENDING_LOCAL_APPROVAL')
    assert.deepEqual(receiver.accepted, [])
    assert.deepEqual(receiver.bodies, [])
  } else {
    assert.deepEqual(receiver.accepted, [handoffId])
    assert.ok(isDeepStrictEqual(JSON.parse(receiver.bodies[0]!), {
      handoffId, requestId, credential: { username: address, password: 'fixture-mail-password', totpSeed: null },
      api: { apiKey: 'fixture-updated-key', serverName: 'fixture-server' }, siteOrigin: 'https://mail.example.test',
    }), 'Received body differs from the Mail-Thunder contract')
    assert.equal(after.state, mode === 'invalid-receipt' ? 'FAILED' : 'DELIVERED')
    if (mode === 'invalid-receipt') assert.equal(after.errorCode, 'DELIVER_REJECTED')
  }
} finally {
  clearTimeout(deadline)
  receiver.server.close()
  await broker.close()
}
