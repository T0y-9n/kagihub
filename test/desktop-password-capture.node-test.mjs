import assert from 'node:assert/strict'
import test from 'node:test'
import { buildDesktopPasswordCaptureCapsule } from '../src/features/browserExtension/desktopPasswordCapture.ts'
import { generateFillKeyPair, openUseOnlyCapsuleWeb } from '../extension/use-only.js'

test('実 P-256 鍵で保存候補を封じ、受け手だけが元の値を開ける', async () => {
  const pair = await generateFillKeyPair()
  const capsule = await buildDesktopPasswordCaptureCapsule({
    requestId: crypto.randomUUID(), deviceFillKeyId: crypto.randomUUID(), publicKeyBase64url: pair.publicKeyBase64url,
    candidate: { id: crypto.randomUUID(), origin: 'https://accounts.example.test', username: '青空太郎', password: '実値-123', passwordKind: 'new', capturedAt: Date.now() },
  })
  const opened = await openUseOnlyCapsuleWeb(capsule, pair.privateKey, [])
  const candidate = JSON.parse(opened.fields.find(field => field.purpose === 'password')?.value)
  assert.equal(candidate.password, '実値-123')
})
