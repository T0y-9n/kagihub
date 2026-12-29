import { describe, expect, it } from 'vitest'
import type { UseOnlyCatalogEntryV1, UseOnlyShareV2 } from '../core/useOnlySharing'
import { visibleReceivedUseOnly } from './useOnlyReceived'
import type { ReceivedUseOnlyRow } from './useOnlySync'

function row(shareId: string, title: string, revokedAt: string | null): ReceivedUseOnlyRow {
  const share: UseOnlyShareV2 = {
    schema_version: 2, share_id: shareId, owner_user_id: '11111111-1111-4111-8111-111111111111',
    recipient_user_id: '22222222-2222-4222-8222-222222222222', scope_kind: 'entry', scope_root_id: `root-${shareId}`,
    access_mode: 'use_only', created_at: '2026-11-27T00:00:00.000Z', revoked_at: revokedAt, revision: 1,
  }
  const catalog: UseOnlyCatalogEntryV1 = {
    schema_version: 1, share_id: shareId, entry_ref: `ref-${shareId}`, display_title: title, category_path: '勤怠',
    allowed_origins: ['https://kintai.example.test'], access_mode: 'use_only', usable: revokedAt === null, revision: 1,
  }
  return { share, catalog }
}

describe('受け手に共有された自動入力専用の項目', () => {
  it('解除された共有は出さず、残りを題名の順に並べる', () => {
    const rows = [row('b', '勤怠（夜勤）', null), row('a', '勤怠（日勤）', '2026-11-27T01:00:00.000Z'), row('c', 'メール', null)]
    expect(visibleReceivedUseOnly(rows).map((item) => item.catalog.share_id)).toEqual(['c', 'b'])
  })
})
