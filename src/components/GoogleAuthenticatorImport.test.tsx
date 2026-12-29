import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { applyGoogleAuthenticatorImportChoices, planGoogleAuthenticatorImport, readGoogleAuthenticatorMigrationUri } from '../features/import/googleAuthenticatorMigration'
import { draftToEntry } from '../features/vault/entryDraft'
import type { VaultEntry } from '../features/vault/types'
import { CsvImportDialog } from './CsvImportDialog'
import { GoogleAuthenticatorImport, GoogleAuthenticatorMigrationReview } from './GoogleAuthenticatorImport'
import { TotpPreview } from './TotpPreview'

const encoder = new TextEncoder()

function join(...parts: readonly Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let offset = 0
  for (const part of parts) { output.set(part, offset); offset += part.length }
  return output
}

function variable(value: number): Uint8Array {
  const output: number[] = []
  do { output.push((value & 0x7f) | (value > 0x7f ? 0x80 : 0)); value >>>= 7 } while (value > 0)
  return new Uint8Array(output)
}

function integer(number: number, value: number): Uint8Array { return join(variable(number << 3), variable(value)) }
function bytes(number: number, value: Uint8Array): Uint8Array { return join(variable((number << 3) | 2), variable(value.length), value) }
function text(number: number, value: string): Uint8Array { return bytes(number, encoder.encode(value)) }

function migrationText(): string {
  const seed = encoder.encode('a-real-ui-review-seed')
  const parameters = join(bytes(1, seed), text(2, 'operator-a'), text(3, 'North'), integer(4, 2), integer(5, 2), integer(6, 2))
  const payload = join(bytes(1, parameters), integer(2, 1), integer(3, 2), integer(5, 71))
  let binary = ''
  for (const byte of payload) binary += String.fromCharCode(byte)
  return `otpauth-migration://offline?data=${encodeURIComponent(btoa(binary))}`
}

describe('Google Authenticator migration UI', () => {
  it('keeps QR and pasted-text entry inside the existing import dialog content', () => {
    let saved: VaultEntry[] = []
    const save = async (choices: Parameters<typeof applyGoogleAuthenticatorImportChoices>[1]) => { saved = applyGoogleAuthenticatorImportChoices(saved, choices) }
    const html = renderToStaticMarkup(<GoogleAuthenticatorImport existing={saved} canWriteShared={false} onImport={save} />)
    expect(html).toContain('Google Authenticatorから取り込む')
    expect(html).toContain('移行QRを読み取る')
    expect(html).toContain('移行文字列を貼り付ける')
    expect(html).toContain('取り込み後は画像と移行文字列を保持しません')
    expect(html).not.toContain('modal-actions')
  })

  it('places the migration reader in the existing import dialog', () => {
    let saved: VaultEntry[] = []
    let closed = false
    const saveBrowser = async () => { saved = [...saved] }
    const saveAuthenticator = async (choices: Parameters<typeof applyGoogleAuthenticatorImportChoices>[1]) => {
      saved = applyGoogleAuthenticatorImportChoices(saved, choices)
    }
    const html = renderToStaticMarkup(<CsvImportDialog existing={saved} canWriteShared={false} onImport={saveBrowser}
      onImportAuthenticator={saveAuthenticator} onClose={() => { closed = true }} />)
    expect(html).toContain('Google Authenticatorから取り込む')
    expect(html).toContain('CSV・CXF・1PUX・JSONファイルを選ぶ')
    expect(closed).toBe(false)
  })

  it('shows only review metadata and the existing-item proposal, never the seed or URI', () => {
    const payload = readGoogleAuthenticatorMigrationUri(migrationText())
    const existing = draftToEntry({
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: 'North', url: String(), username: 'operator-a', password: String(),
      totp: 'otpauth://totp/North%3Aoperator-a?secret=JBSWY3DPEHPK3PXP&issuer=North&algorithm=SHA1&digits=6&period=30',
      description: String(), environment: 'other', ownerLabel: String(), tags: String(), favorite: false, space: 'personal',
    })
    let choices = planGoogleAuthenticatorImport(payload.accounts, [existing])
    let saved: VaultEntry[] = [existing]
    const change = (next: typeof choices) => { choices = next }
    const save = async () => { saved = applyGoogleAuthenticatorImportChoices(saved, choices) }
    const reset = () => { choices = [] }
    const html = renderToStaticMarkup(<GoogleAuthenticatorMigrationReview choices={choices} scanned={1} remaining={1} batchSize={2}
      canWriteShared={false} busy={false} onChange={change} onImport={save} onReset={reset} />)

    for (const visible of ['North', 'operator-a', '8桁', 'SHA256', 'TOTP', '既存の「North」のワンタイムを置き換え',
      '新しいログインを作成', '2枚中1枚を読み取り・残り1枚']) {
      expect(html).toContain(visible)
    }
    expect(html).not.toContain('secret=')
    expect(html).not.toContain('otpauth://')
  })

  it('shows imported HOTP as retained without trying to generate a TOTP code', () => {
    const html = renderToStaticMarkup(<TotpPreview
      uri="otpauth://hotp/Switch%3Aoperator-b?secret=JBSWY3DPEHPK3PXP&issuer=Switch&algorithm=SHA1&digits=6&counter=7" />)
    expect(html).toContain('HOTPとして保持済み')
    expect(html).not.toContain('TOTPの設定を読めません')
  })
})
