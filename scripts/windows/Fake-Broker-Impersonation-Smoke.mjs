import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { authenticatedBrokerFetch } from '../../extension/security.js'

const received = []
const server = createServer((request, response) => {
  const chunks = []
  request.on('data', (chunk) => chunks.push(chunk))
  request.on('end', () => {
    received.push({ url: request.url, headers: request.headers, body: Buffer.concat(chunks).toString('utf8') })
    const clientNonce = new URL(request.url ?? '/', 'http://127.0.0.1:7341').searchParams.get('clientNonce')
    const body = JSON.stringify({ version: 1, clientKind: 'extension', bootId: 'A'.repeat(22), challengeNonce: 'B'.repeat(32), clientNonce, expiresAt: Date.now() + 10_000, serverProof: 'C'.repeat(43) })
    response.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) }); response.end(body)
  })
})
await new Promise((resolve, reject) => { server.once('error', reject); server.listen(7341, '127.0.0.1', resolve) })
try {
  await assert.rejects(() => authenticatedBrokerFetch('http://127.0.0.1:7341', 'A'.repeat(43), '/v1/session', { method: 'POST', body: '{}' }), /BROKER_IDENTITY_MISMATCH/u)
  assert.equal(received.length, 1)
  assert.match(received[0].url, /^\/v1\/auth\/challenge\?client=extension&clientNonce=/u)
  assert.equal(received[0].headers.authorization, undefined)
  assert.equal(received[0].headers['x-kv-signature'], undefined)
  assert.equal(received[0].body, '')
  process.stdout.write('PASS fake loopback listener received challenge only; no token, request proof, or body\n')
} finally {
  await new Promise((resolve) => server.close(resolve))
}
