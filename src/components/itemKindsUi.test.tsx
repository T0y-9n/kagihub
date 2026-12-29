import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { draftToEntry } from '../features/vault/entryDraft'
import type { EntryDraft, VaultEntry } from '../features/vault/types'
import { importPreview } from './CsvImportDialog'
import { DetailPane } from './DetailPane'
import { EntryDialog } from './EntryDialog'
import { EntryList } from './EntryList'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

// A public test card number, assembled so no long digit run sits in the source.
const VISA = '4' + '1'.repeat(15)
const secretPin = String(1000 + Math.floor(Math.random() * 9000))

function day(offset: number): string {
  const date = new Date()
  date.setDate(date.getDate() + offset)
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`
}

function saved(kind: EntryDraft['kind'], title: string, itemValues: EntryDraft['itemValues']): VaultEntry {
  return draftToEntry({ kind, title, url: '', username: '', password: '', parentId: null, description: '', environment: 'other',
    ownerLabel: '', tags: '', favorite: false, space: 'personal', itemValues })
}

const card = saved('card', '普段のカード', { 'card-holder': 'TARO YAMADA', 'card-number': VISA, 'card-expiry': '03/2099', 'card-cvc': '123', 'card-pin': secretPin })
const licence = saved('identity', '介護福祉士の登録証', { 'id-type': '介護福祉士', 'id-name': '山田 太郎', 'id-number': 'R-0001', 'id-expiry': day(20) })
const expired = saved('identity', '古い免許証', { 'id-type': '運転免許証', 'id-expiry': day(-3) })
const note = saved('note', '金庫のメモ', { 'note-body': '一行目\n二行目' })
const passkeyPrivateKey = `-----BEGIN PRIVATE KEY-----\n${crypto.randomUUID()}\n-----END PRIVATE KEY-----`
const passkey = saved('passkey', '試験サイトのパスキー', { 'passkey-rp-id': 'login.example.test', 'passkey-username': '利用者',
  'passkey-user-handle': 'dXNlcg', 'passkey-credential-id': 'Y3JlZA', 'passkey-private-key': passkeyPrivateKey, 'passkey-sign-count': '3' })

function getByRole(html: string, role: 'button', name: string): string {
  const candidates = html.match(/<button\b[^>]*>[\s\S]*?<\/button>/g) ?? []
  const found = candidates.find(candidate => candidate.replace(/<[^>]+>/g, '').trim() === name)
  if (!found) throw new Error(`${role} named ${name} was not found`)
  return found
}

const dialog = (entry?: VaultEntry) => renderToStaticMarkup(<EntryDialog entry={entry} parentId={null} allEntries={entry ? [entry] : []}
  currentSpace="personal" mode="advanced" onSave={() => undefined} onClose={() => undefined} />)
const detail = (entry: VaultEntry) => renderToStaticMarkup(<DetailPane entry={entry} allEntries={[entry]} mode="simple"
  onEdit={() => undefined} onDelete={() => undefined} onHistory={() => undefined} onChooseNotice={async () => undefined} />)

describe('new item dialog', () => {
  it('lets the person choose every item kind by role and visible name', () => {
    const html = dialog()
    for (const label of ['秘密のメモ', 'クレジットカード', '身分証・資格', 'ソフトのライセンス', '銀行口座', 'Wi-Fi', 'サーバー・データベース', '環境変数', 'SSH の鍵', 'パスキー']) {
      expect(getByRole(html, 'button', label)).toContain('type="button"')
    }
  })

  it('uses a choice for Wi-Fi security and hides every new secret field', () => {
    const wifi = dialog(saved('wifi', '作業場のWi-Fi', { 'wifi-ssid': '作業場', 'wifi-security': 'WPA3-Personal', 'wifi-password': crypto.randomUUID() }))
    expect(wifi).toMatch(/暗号の方式<select/)
    expect(wifi).toContain('WPA3-Personal')
    expect(wifi).toContain('WPA2-Enterprise')
    expect(wifi).toMatch(/Wi-Fiのパスワード<div class="password-input-row"><input type="password"/)
    expect(wifi).toMatch(/<input type="checkbox"[^>]*\/>隠しネットワーク/)
    const license = dialog(saved('license', '描画ソフト', { 'license-key': crypto.randomUUID(), 'license-expiry': day(20) }))
    expect(license).toMatch(/ライセンスキー<div class="password-input-row"><input type="password"/)
    expect(license).toMatch(/期限<input type="date"/)
    const bank = dialog(saved('bank', '試験銀行', { 'bank-account-number': '12-34-56', 'bank-pin': '0420' }))
    expect(bank).toMatch(/口座番号<div class="password-input-row"><input type="password"/)
    expect(bank).toMatch(/暗証番号<div class="password-input-row"><input type="password"/)
    const server = dialog(saved('server', '試験DB', { 'server-type': 'PostgreSQL', 'server-password': crypto.randomUUID() }))
    expect(server).toMatch(/種類<input[^>]*value="PostgreSQL"/)
    expect(server).toMatch(/パスワード<div class="password-input-row"><input type="password"/)
  })

  it('edits a card with its own fields, the number hidden, and no login parts', () => {
    const html = dialog(card)
    expect(html).toContain('aria-label="クレジットカードを編集"')
    expect(html).toMatch(/カード番号<div class="password-input-row"><input type="password"/)
    expect(html).toContain('VISA')
    expect(html).not.toContain('URL（Webサイト')
    expect(html).not.toContain('Auto-Type（任意）')
    expect(html).not.toContain('ワンタイムコード')
    // A saved card shows its kind without exposing any control that could convert it.
    expect(html).toContain('<p class="entry-editor-kind">クレジットカード</p>')
    expect(html).not.toContain('aria-label="項目の種類"')
    expect(html).not.toMatch(/<option\s+value="(?:login|group)"/u)
  })

  it('warns when the card number fails the check digit', () => {
    const broken = saved('card', '打ち間違い', { 'card-number': VISA.slice(0, -1) + '2' })
    expect(dialog(broken)).toContain('番号の最後の桁が合いません')
    expect(dialog(card)).not.toContain('番号の最後の桁が合いません')
  })

  it('edits an identity with dates and how early to warn', () => {
    const html = dialog(licence)
    expect(html).toMatch(/有効期限<input type="date"/)
    expect(html).toContain('期限の知らせ')
  })

  it('edits a note body as several lines', () => {
    expect(dialog(note)).toMatch(/本文<textarea[^>]*>一行目\n二行目<\/textarea>/)
  })
})

describe('item detail', () => {
  it('shows a card by kind, hides the number and PIN, and names the brand', () => {
    const html = detail(card)
    expect(html).toContain('<span class="eyebrow">クレジットカード</span>')
    expect(html).not.toContain(VISA)
    expect(html).not.toContain(secretPin)
    expect(html).toContain('カード番号を表示')
    expect(html).toContain('暗証番号を表示')
    expect(html).toContain('VISA')
    expect(html).not.toContain('安全性（端末内で確認）')
    expect(html).toContain('履歴・復元')
    expect(html).toContain('<p class="browser-fill-hint">ブラウザで入れられます</p>')
    expect(html).not.toMatch(/<button[^>]*>ブラウザで入れられます<\/button>/u)
    expect(detail(licence)).toContain('<p class="browser-fill-hint">ブラウザで入れられます</p>')
    expect(detail(note)).not.toContain('ブラウザで入れられます')
  })

  it('shows the expiry in yellow when close and red once passed, with the notice choice', () => {
    expect(detail(licence)).toMatch(/class="item-expiry soon"[^>]*>.*あと20日/)
    expect(detail(expired)).toMatch(/class="item-expiry expired"[^>]*>.*3日前に切れています/)
    expect(detail(licence)).toContain('aria-label="期限の知らせ"')
    // The notice setting is not shown again as a plain field.
    expect(detail(licence)).not.toContain('期限の知らせ（日前）')
  })

  it('shows a note body with formatting and a named plain-text switch', () => {
    const html = detail({ ...note, fields: note.fields.map(field => field.purpose === 'note-body'
      ? { ...field, value: '# 一行目\n二行目' } : field) })
    expect(html).toContain('aria-label="本文を書式なしで見る"')
    expect(html).toContain('<div class="markdown-rendered"><h4>一行目</h4><p>二行目</p></div>')
  })

  it('shows a passkey site, user, and creation time without exposing or copying its private key', () => {
    const html = detail(passkey)
    expect(html).toContain('login.example.test')
    expect(html).toContain('利用者')
    expect(html).toContain('作った日')
    expect(html).not.toContain(passkeyPrivateKey)
    expect(html).not.toContain('秘密鍵を表示')
    expect(html).not.toContain('秘密鍵をコピー')
    expect(html).not.toContain('秘密鍵を大きく表示')
  })

  it('keeps a hidden note body hidden instead of formatting its value', () => {
    const hidden = crypto.randomUUID()
    const html = detail({ ...note, fields: note.fields.map(field => field.purpose === 'note-body'
      ? { ...field, value: hidden, sensitive: true } : field) })
    expect(html).not.toContain(hidden)
    expect(html).toContain('aria-label="本文を表示"')
    expect(html).not.toContain('aria-label="本文を書式なしで見る"')
  })

  it('keeps the Wi-Fi QR hidden at first and refuses Enterprise security in the detail', () => {
    const secret = crypto.randomUUID()
    const personal = saved('wifi', '作業場のWi-Fi', { 'wifi-ssid': '作業場', 'wifi-security': 'WPA2-Personal',
      'wifi-password': secret, 'wifi-hidden': 'true' })
    const personalHtml = detail(personal)
    expect(personalHtml).toContain('接続用の QR を出す')
    expect(personalHtml).not.toContain('Wi-Fi接続用QR')
    expect(personalHtml).not.toContain(secret)
    expect(personalHtml).toMatch(/隠しネットワーク[\s\S]*?<span class="field-value[^>]*">はい<\/span>/)

    const enterprise = saved('wifi', '社内Wi-Fi', { 'wifi-ssid': '社内', 'wifi-security': 'WPA2-Enterprise', 'wifi-password': secret })
    const enterpriseHtml = detail(enterprise)
    expect(enterpriseHtml).toContain('この方式は QR で接続できません')
    expect(enterpriseHtml).not.toContain('接続用の QR を出す')
  })

  it('shows the item memo with the same formatting switch', () => {
    const html = detail({ ...note, description: '## 補足\n本文' })
    expect(html).toContain('aria-label="メモを書式なしで見る"')
    expect(html).toContain('<div class="markdown-rendered"><h5>補足</h5><p>本文</p></div>')
  })
})

describe('security screen', () => {
  it('counts general item expiries and exposes text buttons that narrow the expiry list', () => {
    const expiredLogin = { ...saved('login', '契約用のログイン', undefined), expiresAt: day(-1) }
    const soonNote = { ...note, expiresAt: day(7) }
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[expiredLogin, soonNote, card]} value={5} onChange={() => undefined}
      onOpenEntry={() => undefined} onClose={() => undefined} />)
    const filters = html.match(/<div class="entry-expiry-filters"[^>]*>[\s\S]*?<\/div>/u)?.[0] ?? ''
    expect(getByRole(filters, 'button', '期限切れ 1件')).toContain('aria-pressed="false"')
    expect(getByRole(filters, 'button', '30日以内 1件')).toContain('aria-pressed="false"')
    expect(html).toContain('個人 / 契約用のログイン')
    expect(html).toContain('個人 / 金庫のメモ')
  })

  it('lists expired and soon-to-expire cards and identities in the one expiry list, the expired first, naming the field', () => {
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[card, licence, expired, note]} value={5} onChange={() => undefined}
      onOpenEntry={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('有効期限が切れた・近いものが2件あります')
    // The card, identity and license dates join the item expiry list instead of a section of their own.
    expect(html).not.toContain('id="item-expiry-title"')
    const section = html.match(/<section\b[^>]*aria-labelledby="general-entry-expiry-title"[^>]*>[\s\S]*?<\/section>/u)?.[0] ?? ''
    const filters = html.match(/<div class="entry-expiry-filters"[^>]*>[\s\S]*?<\/div>/u)?.[0] ?? ''
    expect(getByRole(filters, 'button', '期限切れ 1件')).toContain('aria-pressed="false"')
    expect(getByRole(filters, 'button', '30日以内 1件')).toContain('aria-pressed="false"')
    expect(section.indexOf('個人 / 古い免許証')).toBeGreaterThan(-1)
    expect(section.indexOf('個人 / 古い免許証')).toBeLessThan(section.indexOf('個人 / 介護福祉士の登録証'))
    expect(section).toContain('身分証・資格の有効期限・')
    expect(section).not.toContain('普段のカード')
    expect(html).not.toContain('R-0001')
  })

  it('names the general item expiry as such in the same list', () => {
    const soonNote = { ...note, expiresAt: day(7) }
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[soonNote]} value={5} onChange={() => undefined}
      onOpenEntry={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('項目の有効期限・')
  })

  it('shows an unreadable expiry apart, without counting it as expired or close', () => {
    const unknown = saved('identity', '書き方の違う免許証', { 'id-type': '運転免許証', 'id-expiry': '来年の春' })
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[unknown]} value={5} onChange={() => undefined}
      onOpenEntry={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('有効期限が近いものはありません')
    expect(getByRole(html, 'button', '期限切れ 0件')).toBeTruthy()
    expect(html).toContain('日付として読めない期限が1件あります')
    expect(html).toContain('個人 / 書き方の違う免許証')
    expect(html).toContain('身分証・資格の有効期限「来年の春」')
  })

  it('says so when nothing is close to expiring', () => {
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[card, note]} value={5} onChange={() => undefined}
      onOpenEntry={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('有効期限が近いものはありません')
  })
})

describe('list rows', () => {
  it('shows general expiry marks on logins and notes without disabling them', () => {
    const login = { ...saved('login', '期限のあるログイン', undefined), expiresAt: day(-1) }
    const expiringNote = { ...note, expiresAt: day(7) }
    const html = renderToStaticMarkup(<EntryList entries={[login, expiringNote]} allEntries={[login, expiringNote]} selectedId={null}
      search="" heading="一番上" sort="title" tags={[]} selectedTag={null} onTagChange={() => undefined}
      onSortChange={() => undefined} onSelect={() => undefined} />)
    expect(html).toContain('期限切れ')
    expect(html).toContain('あと7日')
    expect(html.match(/<button type="button"/gu)).toHaveLength(2)
    expect(html).not.toContain('disabled=""')
  })

  it('shows the brand and last four digits, and an expiry mark', () => {
    const html = renderToStaticMarkup(<EntryList entries={[card, licence, expired]} allEntries={[card, licence, expired]} selectedId={null}
      search="" heading="一番上" sort="title" tags={[]} selectedTag={null} onTagChange={() => undefined}
      onSortChange={() => undefined} onSelect={() => undefined} onCreate={() => undefined} />)
    expect(html).toContain('VISA •••• 1111')
    expect(html).not.toContain(VISA)
    expect(html).toContain('entry-expiry soon')
    expect(html).toContain('entry-expiry expired')
    // The mark says which date it counts, so a search for expiring items explains each row.
    expect(html).toMatch(/class="entry-expiry expired" title="身分証・資格の有効期限 \d{4}\/\d{2}\/\d{2}"/u)
  })
})

describe('import review', () => {
  it('names the kind, and never shows a card number or ID number placed in the name', () => {
    const base = { id: 'r', included: true, space: 'personal' as const, parentId: null, url: '', username: '', password: '', note: '' }
    expect(importPreview({ ...base, kind: 'card', name: VISA, itemValues: { 'card-number': VISA } })).toEqual({ name: '名称未設定', host: '', kind: 'クレジットカード' })
    expect(importPreview({ ...base, kind: 'identity', name: '免許 R-0001', itemValues: { 'id-number': 'R-0001' } }).name).toBe('名称未設定')
    expect(importPreview({ ...base, kind: 'note', name: 'メモ', itemValues: { 'note-body': '本文' } })).toEqual({ name: 'メモ', host: '', kind: '秘密のメモ' })
    expect(importPreview({ ...base, url: 'https://example.test/', name: 'Example' }).kind).toBe('ログイン情報')
  })
})
