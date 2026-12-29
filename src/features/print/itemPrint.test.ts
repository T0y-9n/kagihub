import { describe, expect, it } from 'vitest'
import type { CredentialField, VaultEntry } from '../vault/types'
import { buildItemPrintSheets, PRINT_MASK } from './itemPrint'
import { setLocale, t } from '../../i18n/translate'

function field(purpose: CredentialField['purpose'], label: string, value: string, sensitive = false): CredentialField {
  return { id: crypto.randomUUID(), label, purpose, value, sensitive, autofill: false }
}

function item(overrides: Partial<VaultEntry>): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title: '項目', description: '', environment: 'other', ownerLabel: '',
    url: '', fields: [], tags: [], favorite: false, updatedAt: '2026-12-02T00:00:00.000Z', space: 'personal', ...overrides,
  }
}

describe('item print sheets', () => {
  it('hides passwords, secret fields and the TOTP seed unless asked', () => {
    const password = crypto.randomUUID()
    const seed = crypto.randomUUID()
    const pin = crypto.randomUUID()
    const login = item({ title: '会計ソフト', url: 'https://app.example.test', fields: [
      field('username', 'ログインID', 'staff-01'),
      field('password', 'パスワード', password, true),
      field('otp-secret', 'TOTP', seed, true),
      field('text', '暗証', pin, true),
    ] })
    const [sheet] = buildItemPrintSheets([login], [login], { revealSecrets: false })
    expect(JSON.stringify(sheet)).not.toContain(password)
    expect(JSON.stringify(sheet)).not.toContain(seed)
    expect(JSON.stringify(sheet)).not.toContain(pin)
    expect(sheet.rows).toContainEqual({ label: 'ログインID', value: 'staff-01', masked: false })
    expect(sheet.rows).toContainEqual({ label: 'パスワード', value: PRINT_MASK, masked: true })
    expect(sheet.rows).toContainEqual({ label: 'TOTP', value: PRINT_MASK, masked: true })
    expect(sheet.rows).toContainEqual({ label: '暗証', value: PRINT_MASK, masked: true })
    expect(sheet.title).toBe('会計ソフト')
    expect(sheet.url).toBe('https://app.example.test')
  })

  it('shows the secrets when chosen, but never private keys', () => {
    const password = crypto.randomUUID()
    const seed = crypto.randomUUID()
    const privateKey = crypto.randomUUID()
    const login = item({ fields: [field('password', 'パスワード', password, true), field('otp-secret', 'TOTP', seed, true)] })
    const ssh = item({ kind: 'ssh-key', title: 'サーバーの鍵', fields: [field('ssh-private-key', '秘密鍵', privateKey, true), field('ssh-public-key', '公開鍵', 'ssh-ed25519 AAAA')] })
    const sheets = buildItemPrintSheets([login, ssh], [login, ssh], { revealSecrets: true })
    expect(sheets[0].rows).toContainEqual({ label: 'パスワード', value: password, masked: false })
    expect(sheets[0].rows).toContainEqual({ label: 'TOTP', value: seed, masked: false })
    expect(JSON.stringify(sheets[1])).not.toContain(privateKey)
    expect(sheets[1].rows).toContainEqual({ label: '公開鍵', value: 'ssh-ed25519 AAAA', masked: false })
  })

  it('hides a certificate password whose field was not marked, and prints choices in the display language', () => {
    const secret = crypto.randomUUID()
    const certificate = item({ kind: 'client-certificate', fields: [field('certificate-password', '取り出しのパスワード', secret)] })
    const bank = item({ kind: 'bank', fields: [field('bank-account-type', '口座の種別', '普通')] })
    const wifi = item({ kind: 'wifi', fields: [field('wifi-hidden', '隠しネットワーク', 'true'), field('wifi-security', '暗号の方式', 'なし')] })
    setLocale('en')
    try {
      const [first, second, third] = buildItemPrintSheets([certificate, bank, wifi], [certificate, bank, wifi], { revealSecrets: false })
      expect(JSON.stringify(first)).not.toContain(secret)
      expect(second.rows[0].value).toBe(t('普通'))
      expect(second.rows[0].value).not.toBe('普通')
      expect(third.rows.map(row => row.value)).toEqual([t('はい'), t('なし')])
    } finally { setLocale('ja') }
  })

  it('keeps the chosen order, skips folders and empty or internal fields', () => {
    const folder = item({ kind: 'group', title: '事務所' })
    const first = item({ title: '一つ目', parentId: folder.id, fields: [field('username', 'ID', ''), field('env-registration', '登録', '{"x":1}')] })
    const second = item({ title: '二つ目' })
    const all = [folder, first, second]
    const sheets = buildItemPrintSheets([second, folder, first], all, { revealSecrets: false })
    expect(sheets.map(sheet => sheet.title)).toEqual(['二つ目', '一つ目'])
    expect(sheets[1].rows).toEqual([])
    expect(sheets[1].path).toBe('事務所 / 一つ目')
  })

  it('splits the note into lines for both line endings', () => {
    const noted = item({ description: '一行目\r\n二行目\n\n四行目' })
    const [sheet] = buildItemPrintSheets([noted], [noted], { revealSecrets: false })
    expect(sheet.noteLines).toEqual(['一行目', '二行目', '', '四行目'])
  })
})
