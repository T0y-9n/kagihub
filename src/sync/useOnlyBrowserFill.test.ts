import { describe, expect, it } from 'vitest'
import { fromB64url, sealUseOnlyCapsuleWeb } from '../core/useOnlyCapsule'
import { generateFillKeyPair, openUseOnlyCapsuleWeb, validateUseOnlyItems } from '../../extension/use-only.js'
import { browserFillItem } from './useOnlyBrowserFill'
import type { ReceivedUseOnlyRow } from './useOnlySync'

const SHARE = '55555555-5555-4555-8555-555555555555'
const REF = '66666666-6666-4666-8666-666666666666'
const DEVICE = '77777777-7777-4777-8777-777777777777'
const ORIGINS = ['https://kintai.example.test']

function row(overrides: { revoked_at?: string | null; usable?: boolean } = {}): ReceivedUseOnlyRow {
  return {
    share: {
      schema_version: 2, share_id: SHARE, owner_user_id: '11111111-1111-4111-8111-111111111111',
      recipient_user_id: '22222222-2222-4222-8222-222222222222', scope_kind: 'entry', scope_root_id: 'e1',
      access_mode: 'use_only', created_at: '2026-11-28T00:00:00Z', revoked_at: overrides.revoked_at ?? null, revision: 3,
    },
    catalog: {
      schema_version: 1, share_id: SHARE, entry_ref: REF, display_title: '勤怠', category_path: '共有/勤怠',
      allowed_origins: ORIGINS, access_mode: 'use_only', usable: overrides.usable ?? true, revision: 3,
    },
  }
}

describe('拡張へ渡す自動入力専用の 1 件', () => {
  it('使える共有は、目録・状態の版・封をそのまま束ね、拡張が受け取って開ける', async () => {
    const key = await generateFillKeyPair()
    const capsule = await sealUseOnlyCapsuleWeb({
      share_id: SHARE, entry_ref: REF, recipient_device_id: DEVICE, device_fill_key_id: key.deviceFillKeyId,
      capsule_revision: 3, allowed_origins: ORIGINS, recipientPublicKey: fromB64url(key.publicKeyBase64url),
      plaintext: { fields: [{ purpose: 'password', value: 'Correct-Horse-9' }], macro_id: null },
    })
    const item = browserFillItem(row(), { result_code: 'OK', revision: 3 }, capsule)
    expect(item?.revision).toBe(3)
    expect(browserFillItem(row(), { result_code: 'OK', revision: 4 }, capsule)).toBeNull()
    const [accepted] = validateUseOnlyItems([item])
    expect(accepted.catalog.allowed_origins).toEqual(ORIGINS)
    const plain = await openUseOnlyCapsuleWeb(accepted.capsule, key.privateKey, accepted.catalog.allowed_origins)
    expect(plain.fields[0].value).toBe('Correct-Horse-9')
  })

  it('解除済み・使えない・状態が OK でない・版が無い・封が無い物は渡さない', () => {
    const capsule = { schema_version: 1 }
    expect(browserFillItem(row({ revoked_at: '2026-11-28T01:00:00Z' }), { result_code: 'OK', revision: 3 }, capsule)).toBeNull()
    expect(browserFillItem(row({ usable: false }), { result_code: 'OK', revision: 3 }, capsule)).toBeNull()
    expect(browserFillItem(row(), { result_code: 'SHARE_REVOKED' }, capsule)).toBeNull()
    expect(browserFillItem(row(), { result_code: 'OK' }, capsule)).toBeNull()
    expect(browserFillItem(row(), { result_code: 'OK', revision: 3 }, null)).toBeNull()
  })
})
