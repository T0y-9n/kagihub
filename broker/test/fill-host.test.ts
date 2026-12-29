import { describe, expect, it, vi } from 'vitest'
import { generateFillKeyPair, sealUseOnlyCapsule } from '../src/fill-crypto.js'
import { UseOnlyFillHost, encodeNativeMessage, decodeNativeMessages, type FillHostDeps } from '../src/fill-host.js'

const entryRef = '22222222-2222-4222-8222-222222222222'
const shareId = '11111111-1111-4111-8111-111111111111'
const operationKey = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const origins = ['https://portal.example.test']

function deps(): FillHostDeps & { typed: string[] } {
  const key = generateFillKeyPair('44444444-4444-4444-8444-444444444444')
  const capsule = sealUseOnlyCapsule({
    share_id: shareId,
    entry_ref: entryRef,
    recipient_device_id: '33333333-3333-4333-8333-333333333333',
    device_fill_key_id: key.deviceFillKeyId,
    capsule_revision: 1,
    allowed_origins: origins,
    recipientPublicKey: key.publicKeyUncompressed,
    plaintext: { fields: [{ purpose: 'username', value: 'alice' }, { purpose: 'password', value: 's3cret' }], macro_id: null },
  })
  const typed: string[] = []
  return {
    typed,
    now: () => 1_000,
    readSession: async () => ({
      schema_version: 1,
      device_id: '33333333-3333-4333-8333-333333333333',
      user_id: '55555555-5555-4555-8555-555555555555',
      sync_base_url: 'https://vault.example.test/api',
      device_token: 'token',
      expires_at: '2099-01-01T00:00:00.000Z',
    }),
    loadFillKey: async () => key,
    lookupShareForEntry: async () => ({ share_id: shareId, allowed_origins: origins }),
    lookupStatus: async () => ({ result_code: 'OK', share_id: shareId, allowed_origins: origins, revision: 1 }),
    lookupCapsule: async () => capsule,
    inject: async (value) => { typed.push(value) },
    log: vi.fn(),
  }
}

describe('use_only native fill host', () => {
  it('forbids credential.read and never echoes secret keys', async () => {
    const host = new UseOnlyFillHost(deps())
    await expect(host.handle({ type: 'credential.read', entry_ref: entryRef })).resolves.toEqual({
      applied: false, result_code: 'ACCESS_MODE_FORBIDS_READ',
    })
    await expect(host.handle({ type: 'credential.use', password: 'x' })).rejects.toThrow()
  })

  it('keeps values out of native replies while typing through the injector', async () => {
    const injected = deps()
    const host = new UseOnlyFillHost(injected)
    const issued = await host.handle({
      type: 'credential.use',
      operation_key: operationKey,
      entry_ref: entryRef,
      target: 'active_tab',
      tab_id: 3,
      top_frame_origin: 'https://portal.example.test',
    })
    expect(JSON.stringify(issued)).not.toMatch(/alice|s3cret/u)
    expect(issued).not.toHaveProperty('purposes')
    const typed = await host.handle({
      type: 'focus_confirmed',
      operation_id: operationKey,
      purpose: 'username',
      tab_id: 3,
      frame_id: 0,
      document_id: 'document-1',
      top_frame_origin: 'https://portal.example.test',
    })
    expect(JSON.stringify(typed)).not.toMatch(/alice|s3cret/u)
    expect(injected.typed).toEqual(['alice'])
  })

  it('rejects a capsule that is not bound to the current share, device, key and revision', async () => {
    for (const mutate of [
      (value: Record<string, unknown>) => { value.share_id = '66666666-6666-4666-8666-666666666666' },
      (value: Record<string, unknown>) => { value.recipient_device_id = '77777777-7777-4777-8777-777777777777' },
      (value: Record<string, unknown>) => { value.capsule_revision = 2 },
    ]) {
      const harness = deps()
      const original = await harness.lookupCapsule({} as never, shareId, entryRef)
      const changed = { ...original } as Record<string, unknown>
      mutate(changed)
      harness.lookupCapsule = async () => changed as never
      const host = new UseOnlyFillHost(harness)
      const result = await host.handle({
        type: 'credential.use', operation_key: operationKey, entry_ref: entryRef,
        target: 'active_tab', tab_id: 3, top_frame_origin: origins[0],
      })
      expect(result.result_code).toBe('CAPSULE_NOT_READY')
      expect(harness.typed).toEqual([])
    }
  })

  it('records pre-injection failures as terminal and does not reuse the operation key', async () => {
    const harness = deps()
    harness.readSession = async () => null
    const host = new UseOnlyFillHost(harness)
    const request = {
      type: 'credential.use', operation_key: operationKey, entry_ref: entryRef,
      target: 'active_tab', tab_id: 3, top_frame_origin: origins[0],
    }
    const first = await host.handle(request)
    expect(first.result_code).toBe('LOCKED')
    harness.readSession = deps().readSession
    const replay = await host.handle(request)
    expect(replay).toMatchObject({ result_code: 'LOCKED', phase: 'FAILED', replayed: true })
    expect(harness.typed).toEqual([])
  })

  it('stops when the share revision changes after decrypting but before typing', async () => {
    const harness = deps()
    const host = new UseOnlyFillHost(harness)
    await host.handle({
      type: 'credential.use', operation_key: operationKey, entry_ref: entryRef,
      target: 'active_tab', tab_id: 3, top_frame_origin: origins[0],
    })
    harness.lookupStatus = async () => ({ result_code: 'OK', share_id: shareId, allowed_origins: origins, revision: 2 })
    const result = await host.handle({
      type: 'focus_confirmed', operation_id: operationKey, purpose: 'username', tab_id: 3,
      frame_id: 0, document_id: 'document-1', top_frame_origin: origins[0],
    })
    expect(result.result_code).toBe('CAPSULE_NOT_READY')
    expect(harness.typed).toEqual([])
  })

  it('encodes native messaging frames with a 4-byte length prefix', () => {
    const framed = encodeNativeMessage({ result_code: 'OK' })
    const decoded = decodeNativeMessages(framed)
    expect(decoded.messages).toEqual([{ result_code: 'OK' }])
    expect(decoded.rest).toHaveLength(0)
  })
})
