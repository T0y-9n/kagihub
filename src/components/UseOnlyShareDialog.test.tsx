import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { generateFillKeyPair } from '../../broker/src/fill-crypto'
import { toBase64Url } from '../core/encoding'
import type { VaultEntry } from '../features/vault/types'
import { prepareUseOnlyPublication } from '../sync/useOnlyShareFlow'
import { collectUseOnlyDrafts, shareableSpaces, UseOnlyShareDialog } from './UseOnlyShareDialog'
import { UseOnlyRecipientPane } from './UseOnlyRecipientPane'

const owner = '11111111-1111-4111-8111-111111111111'
const staff = '22222222-2222-4222-8222-222222222222'

async function publishedRecord() {
  const entry: VaultEntry = { id: crypto.randomUUID(), kind: 'login', parentId: null, title: '勤怠', url: 'https://kintai.example.test/login',
    description: '', ownerLabel: '', environment: 'local', space: 'shared', tags: [], favorite: false, updatedAt: new Date().toISOString(),
    fields: [{ id: 'p', label: 'パスワード', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true }] }
  const device = generateFillKeyPair('44444444-4444-4444-8444-444444444444')
  const keys = [{ device_id: '33333333-3333-4333-8333-333333333333', device_fill_key_id: '44444444-4444-4444-8444-444444444444',
    key_generation: 1, public_key_base64url: toBase64Url(new Uint8Array(device.publicKeyUncompressed)) }]
  const { record } = await prepareUseOnlyPublication({ ownerUserId: owner, entries: [entry], keys,
    request: { recipientUserId: staff, scopeKind: 'entry', scopeRootId: entry.id, drafts: collectUseOnlyDrafts([entry], 'entry', entry.id) } })
  return { ...record, publishState: 'published' as const }
}

describe('自動入力専用の共有の送り直し', () => {
  it('個別カードを選び、支払いサイトのHTTPS URLを入力できる', () => {
    const entry: VaultEntry = { id: crypto.randomUUID(), kind: 'card', parentId: null, title: '支払い用', url: '',
      description: '', ownerLabel: '', environment: 'local', space: 'personal', tags: [], favorite: false, updatedAt: new Date().toISOString(),
      fields: [{ id: 'n', label: 'カード番号', purpose: 'card-number', value: `4${'1'.repeat(15)}`, sensitive: true, autofill: true }] }
    const html = renderToStaticMarkup(<UseOnlyShareDialog recipients={[{ id: staff, label: '職員A' }]} entries={[entry]}
      onShare={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('支払い用')
    expect(html).toContain('支払いサイトの URL（HTTPS）')
  })

  it('送信済みの共有には、受け手の端末が増えた時に封を作り直すボタンが出る', async () => {
    const record = await publishedRecord()
    const html = renderToStaticMarkup(<UseOnlyShareDialog recipients={[]} entries={[]} owned={[record]}
      onShare={() => undefined} onRevoke={() => undefined} onReseal={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('受け手の端末へ送り直す')
    expect(html).not.toContain('>再送<')
  })

  it('解除した共有には送り直すボタンを出さない', async () => {
    const record = await publishedRecord()
    const revoked = { ...record, share: { ...record.share, revoked_at: '2026-11-28T00:00:00.000Z' } }
    const html = renderToStaticMarkup(<UseOnlyShareDialog recipients={[]} entries={[]} owned={[revoked]}
      onShare={() => undefined} onReseal={() => undefined} onClose={() => undefined} />)
    expect(html).not.toContain('受け手の端末へ送り直す')
  })

  it('受け手の欄は、新しい端末で使えない時に何を頼めばよいかを書く', async () => {
    const record = await publishedRecord()
    const html = renderToStaticMarkup(<UseOnlyRecipientPane entry={record.catalog[0]} onOpenSite={() => undefined} />)
    expect(html).toContain('「受け手の端末へ送り直す」')
    expect(html).not.toContain('接続用の QR を出す')
  })
})

describe('whole-vault scope', () => {
  const item = (space: 'shared' | 'personal') => ({ id: crypto.randomUUID(), space }) as VaultEntry

  it('offers only the vault whose items were handed in', () => {
    expect(shareableSpaces([item('personal'), item('personal')])).toEqual(['personal'])
    expect(shareableSpaces([item('shared')])).toEqual(['shared'])
    expect(shareableSpaces([item('personal'), item('shared')])).toEqual(['shared', 'personal'])
  })
})
