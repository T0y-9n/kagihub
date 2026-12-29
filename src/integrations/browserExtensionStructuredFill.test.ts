import { describe, expect, it } from 'vitest'
import type { CredentialField, VaultEntry } from '../features/vault/types'
import { buildExtensionFillItems } from './browserExtension'

const field = (id: string, label: string, purpose: CredentialField['purpose'], value: string, sensitive = false): CredentialField => ({
  id, label, purpose, value, sensitive, autofill: true,
})

function entry(kind: VaultEntry['kind'], title: string, fields: CredentialField[]): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind, title, url: '', description: '', environment: 'other', ownerLabel: '',
    fields, tags: [], favorite: false, updatedAt: new Date().toISOString(), space: 'personal',
  }
}

describe('カードと身元のブラウザ入力用投影', () => {
  it('カードの支払い欄だけを同じ解錠セッションへ渡す', () => {
    const number = `4${'1'.repeat(15)}`
    const card = entry('card', '支払い用', [
      field('h', '名義', 'card-holder', 'TARO YAMADA'),
      field('n', 'カード番号', 'card-number', number, true),
      field('e', '有効期限', 'card-expiry', '03/2099'),
      field('c', 'セキュリティコード', 'card-cvc', '123', true),
      field('p', '暗証番号', 'card-pin', '2468', true),
    ])

    const [projected] = buildExtensionFillItems([card])
    expect(projected?.kind).toBe('card')
    expect(projected?.fields.map((item) => item.purpose)).toEqual(['card-holder', 'card-number', 'card-expiry', 'card-cvc'])
    expect(projected?.fields.find((item) => item.purpose === 'card-number')?.value).toBe(number)
    expect(JSON.stringify(projected)).not.toContain('2468')
  })

  it('身元は住所・連絡先だけを渡し、身分証番号は渡さない', () => {
    const email = ['person', 'example.test'].join('@')
    const identity = entry('identity', '連絡先', [
      field('name', '氏名', 'id-name', '山田 太郎'),
      field('postal', '郵便番号', 'text', '100-0001'),
      field('mail', 'メール', 'email', email),
      field('id', '身分証番号', 'id-number', 'R-2468', true),
    ])

    const [projected] = buildExtensionFillItems([identity])
    expect(projected?.kind).toBe('identity')
    expect(projected?.fields.map((item) => item.label)).toEqual(['氏名', '郵便番号', 'メール'])
    expect(projected?.fields.find((item) => item.label === 'メール')?.value).toBe(email)
    expect(JSON.stringify(projected)).not.toContain('R-2468')
  })

  it('欄の参照は解いた値を渡し、解けない参照の項目は渡さない', () => {
    const number = `4${'2'.repeat(15)}`
    const source = entry('login', '参照元', [field('pw', 'パスワード', 'password', number, true)])
    const card = entry('card', '参照するカード', [
      field('h', '名義', 'card-holder', 'TARO YAMADA'),
      field('n', 'カード番号', 'card-number', `{REF:P@I:${source.id}}`, true),
    ])
    const broken = entry('card', '参照が切れたカード', [field('n', 'カード番号', 'card-number', `{REF:P@I:${crypto.randomUUID()}}`, true)])

    const projected = buildExtensionFillItems([source, card, broken])
    expect(projected.map((item) => item.title)).toEqual(['参照するカード'])
    expect(projected[0]?.fields.find((item) => item.purpose === 'card-number')?.value).toBe(number)
    expect(JSON.stringify(projected)).not.toContain('{REF:')
  })

  it('アーカイブ済みと他の種類は渡さない', () => {
    const archived = { ...entry('card', '保管済み', [field('n', 'カード番号', 'card-number', `4${'1'.repeat(15)}`, true)]), archived: true }
    const note = entry('note', 'メモ', [field('body', '本文', 'note-body', '本文')])
    expect(buildExtensionFillItems([archived, note])).toEqual([])
  })
})
