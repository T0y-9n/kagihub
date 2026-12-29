import { describe, expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import { importBrowserCsv } from './csv'

const existingLogin: VaultEntry = {
  id: 'existing-login', parentId: null, kind: 'login', title: 'Example', description: '',
  environment: 'other', ownerLabel: '', url: 'https://example.com',
  fields: [{ id: 'existing-username', label: 'Username', purpose: 'username', value: 'alice', sensitive: false, autofill: true }],
  tags: [], favorite: false, updatedAt: '2026-01-01T00:00:00.000Z', space: 'personal',
}

describe('browser CSV import after KeePass format support', () => {
  it('keeps duplicate review metadata and imports an Apple OTPAuth value', () => {
    const rows = importBrowserCsv(
      'Name,URL,Username,Password,OTPAuth\nExample,https://example.com,alice,password,otpauth://totp/Example%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=Example',
      [existingLogin],
    )

    expect(rows).toHaveLength(1)
    expect(rows[0]).not.toHaveProperty('relatedIds')
    expect(rows[0]).toMatchObject({
      duplicate: 'vault',
      included: false,
      totp: 'otpauth://totp/Example%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30',
    })
  })

  it('names the CSV line of an unreadable Apple OTPAuth value, like the KeePassXC CSV import does', () => {
    const csv = [
      'Name,URL,Username,Password,OTPAuth',
      'Readable,https://one.example,alice,password,otpauth://totp/One%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=One',
      'Broken,https://two.example,bob,password,otpauth://totp/Two%3Abob?issuer=Two',
    ].join('\n')

    expect(() => importBrowserCsv(csv, [])).toThrow('3行目の確認コードを読み取れません。取り込みを中止しました。')
  })
})

describe('password manager CSV import (moving from Bitwarden or 1Password)', () => {
  it('reads a Bitwarden CSV export, takes its bare TOTP secret and brings its secure notes in as notes', () => {
    // Header row verbatim from https://bitwarden.com/help/condition-bitwarden-import/ (read 2026-12-01).
    const generated = crypto.randomUUID()
    const csv = [
      'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
      'Social,1,login,Twitter,,,0,https://twitter.com/login,twitter-user,' + generated + ',JBSWY3DPEHPK3PXP',
      ',,note,My Note,"This is a secure note.",,,,,,',
      ',,login,EVGA,,,,https://www.evga.com/support/login.asp,evga-user,fakepassword,',
    ].join('\n')

    const rows = importBrowserCsv(csv, [])

    // Since the note kind exists (2026-12-01), the secure note comes in as a note, after the logins.
    expect(rows.map((row) => [row.kind ?? 'login', row.name])).toEqual([['login', 'Twitter'], ['login', 'EVGA'], ['note', 'My Note']])
    expect(rows[2]).toMatchObject({ itemValues: { 'note-body': 'This is a secure note.' }, password: '', url: '' })
    expect(rows[0]).toMatchObject({
      url: 'https://twitter.com/login', username: 'twitter-user', password: generated, included: true,
      totp: 'otpauth://totp/Twitter%3Atwitter-user?secret=JBSWY3DPEHPK3PXP&issuer=Twitter&algorithm=SHA1&digits=6&period=30',
    })
    expect(rows[1]).not.toHaveProperty('totp')
  })

  it('reads the 1Password CSV columns named Website and One-time password', () => {
    // Column names as listed on https://support.1password.com/export/ (read 2026-12-01).
    const generated = crypto.randomUUID()
    const csv = [
      'Title,Website,Username,Password,One-time password,Favorite status,Archived status,Tags,Notes',
      'Example,https://example.org,alice,' + generated + ',JBSWY3DPEHPK3PXP,false,false,,remember me',
    ].join('\n')

    const rows = importBrowserCsv(csv, [])

    expect(rows).toHaveLength(1)
    expect(rows[0]).toMatchObject({ name: 'Example', url: 'https://example.org', username: 'alice', password: generated, note: 'remember me' })
    expect(rows[0].totp).toMatch(/^otpauth:\/\/totp\/Example%3Aalice\?secret=JBSWY3DPEHPK3PXP/)
  })
})

describe('duplicates of a login that has several URLs', () => {
  const header = 'name,url,username,password\n'

  it('finds a row that matches a second URL of a saved login', () => {
    const saved: VaultEntry = { ...existingLogin, urlRules: [{ id: crypto.randomUUID(), url: 'https://second.example.com', mode: 'host' }] }
    const [row] = importBrowserCsv(`${header}Second,https://second.example.com,alice,${crypto.randomUUID()}\n`, [saved])
    expect(row).toMatchObject({ duplicate: 'vault', included: false })
  })

  it('still finds a row without a URL and a second user name of a saved login', () => {
    const noUrl: VaultEntry = { ...existingLogin, id: crypto.randomUUID(), url: '' }
    expect(importBrowserCsv(`${header}Example,,alice,${crypto.randomUUID()}\n`, [noUrl])[0]).toMatchObject({ duplicate: 'vault' })
    const two: VaultEntry = { ...existingLogin, fields: [...existingLogin.fields, { ...existingLogin.fields[0]!, id: crypto.randomUUID(), value: 'bob' }] }
    expect(importBrowserCsv(`${header}Example,https://example.com,bob,${crypto.randomUUID()}\n`, [two])[0]).toMatchObject({ duplicate: 'vault' })
  })
})
