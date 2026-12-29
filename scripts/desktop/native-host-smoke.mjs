import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { resolve } from 'node:path'

const executable = resolve(process.argv[2] ?? '')
const origin = 'chrome-extension://ldpehloghmdpjckjofcmliembdjnhmkb/'
const request = Buffer.from(JSON.stringify({ type: 'fill_key_public' }), 'utf8')
const frame = Buffer.alloc(4 + request.length)
frame.writeUInt32LE(request.length, 0)
request.copy(frame, 4)

const child = spawn(executable, [origin], { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true })
const stdout = []
const stderr = []
child.stdout.on('data', (chunk) => stdout.push(chunk))
child.stderr.on('data', (chunk) => stderr.push(chunk))
child.stdin.end(frame)

const timeout = setTimeout(() => child.kill(), 15_000)
const exitCode = await new Promise((resolveExit, reject) => {
  child.once('error', reject)
  child.once('close', resolveExit)
})
clearTimeout(timeout)
assert.equal(exitCode, 0, Buffer.concat(stderr).toString('utf8'))
const replyFrame = Buffer.concat(stdout)
assert.ok(replyFrame.length >= 4)
const length = replyFrame.readUInt32LE(0)
assert.equal(replyFrame.length, 4 + length)
const reply = JSON.parse(replyFrame.subarray(4).toString('utf8'))
assert.equal(typeof reply.device_fill_key_id, 'string', JSON.stringify(reply))
assert.equal(reply.algorithm, 'ECDH-P256')
assert.equal(Buffer.from(reply.public_key_base64url, 'base64url').length, 65)
assert.doesNotMatch(JSON.stringify(reply), /private|password|token|ciphertext/iu)
process.stdout.write('PASS installed Native Messaging host returned only the public fill-key contract\n')
