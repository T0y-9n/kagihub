import { describe, expect, it } from 'vitest'
import { fromB64url, sealUseOnlyCapsuleWeb } from '../core/useOnlyCapsule'
// The extension's own module: the same file the service worker imports.
import {
  checkUseOnlyCapsule,
  generateFillKeyPair,
  openUseOnlyCapsuleWeb,
  useOnlyCandidates,
  validateUseOnlyItems,
} from '../../extension/use-only.js'

const SHARE = '55555555-5555-4555-8555-555555555555'
const REF = '66666666-6666-4666-8666-666666666666'
const DEVICE = '77777777-7777-4777-8777-777777777777'
const ORIGINS = ['https://kintai.example.test']

async function sealedFor(key: { deviceFillKeyId: string; publicKeyBase64url: string }, password: string, revision = 1) {
  return sealUseOnlyCapsuleWeb({
    share_id: SHARE, entry_ref: REF, recipient_device_id: DEVICE, device_fill_key_id: key.deviceFillKeyId,
    capsule_revision: revision, allowed_origins: ORIGINS, recipientPublicKey: fromB64url(key.publicKeyBase64url),
    plaintext: { fields: [{ purpose: 'username', value: 'staff01' }, { purpose: 'password', value: password }], macro_id: null },
  })
}

function item(capsule: Record<string, unknown>, overrides: Record<string, unknown> = {}) {
  return {
    catalog: {
      share_id: SHARE, entry_ref: REF, display_title: '勤怠', category_path: '共有/勤怠',
      allowed_origins: ORIGINS, usable: true, revision: 1,
    },
    revision: 1,
    capsule,
    ...overrides,
  }
}

describe('拡張の自動入力専用の受け口', () => {
  it('拡張の鍵は取り出せない形で作られ、公開鍵だけを渡せる', async () => {
    const key = await generateFillKeyPair()
    expect(key.privateKey.extractable).toBe(false)
    const raw = fromB64url(key.publicKeyBase64url)
    expect(raw.length).toBe(65)
    expect(raw[0]).toBe(0x04)
    expect(key.deviceFillKeyId).toMatch(/^[0-9a-f-]{36}$/u)
  })

  it('PWA が拡張の公開鍵に宛てて作った封を、拡張の鍵で開ける。許可サイトが違えば開かない', async () => {
    const key = await generateFillKeyPair()
    const capsule = await sealedFor(key, 'Correct-Horse-9')
    const plain = await openUseOnlyCapsuleWeb(capsule, key.privateKey, ORIGINS)
    expect(plain.fields.find((field: { purpose: string }) => field.purpose === 'password')?.value).toBe('Correct-Horse-9')
    await expect(openUseOnlyCapsuleWeb(capsule, key.privateKey, ['https://evil.example.test'])).rejects.toThrow('INVALID_CAPSULE')
  })

  it('候補は、開いているページの origin が許可サイトと完全に一致し、使える物だけ。値は候補に載らない', async () => {
    const key = await generateFillKeyPair()
    const capsule = await sealedFor(key, 'Correct-Horse-9')
    const items = validateUseOnlyItems([
      item(capsule),
      item(capsule, { catalog: { ...item(capsule).catalog, entry_ref: '88888888-8888-4888-8888-888888888888', usable: false } }),
      { catalog: { ...item(capsule).catalog, allowed_origins: ['http://kintai.example.test'] }, revision: 1, capsule },
      'not an item',
    ])
    expect(items).toHaveLength(2)
    const found = useOnlyCandidates(items, 'https://kintai.example.test/login?next=1')
    expect(found).toEqual([{ entryRef: REF, title: '勤怠', path: '共有/勤怠' }])
    expect(useOnlyCandidates(items, 'https://kintai.example.test.evil.example/login')).toEqual([])
    expect(JSON.stringify(found)).not.toContain('Correct-Horse-9')
  })

  it('封の版・鍵・共有が目録と合わなければ開けずに理由を返す', async () => {
    const key = await generateFillKeyPair()
    const current = validateUseOnlyItems([item(await sealedFor(key, 'p1'))])[0]
    expect(checkUseOnlyCapsule(current, key.deviceFillKeyId)).toBeNull()
    expect(checkUseOnlyCapsule(current, '99999999-9999-4999-8999-999999999999')).toBe('CAPSULE_NOT_READY')
    const stale = validateUseOnlyItems([item(await sealedFor(key, 'p1', 1), { revision: 2 })])[0]
    expect(checkUseOnlyCapsule(stale, key.deviceFillKeyId)).toBe('CAPSULE_NOT_READY')
  })
})
