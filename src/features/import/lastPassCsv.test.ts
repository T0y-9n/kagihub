import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { draftToEntry } from '../vault/entryDraft'
import { itemFieldValue } from '../vault/itemKinds'
import { importBrowserCsv, importedRowToDraft, selectedImportRows } from './csv'
import { importLastPassCsv, isLastPassCsv } from './lastPassCsv'
import { importExportFile } from './importFile'

const HEADER = ['url', 'username', 'password', 'totp', 'extra', 'name', 'grouping', 'fav']

/** One LastPass export line; every cell quoted the way LastPass writes cells holding commas or newlines. */
const line = (cells: string[]) => cells.map((cell) => `"${cell.replace(/"/g, '""')}"`).join(',')

/** Writes the export to a real file (with the BOM LastPass may put first) and reads it back. */
async function throughFile(rows: string[][]): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-lastpass-'))
  const path = join(directory, 'lastpass_export.csv')
  try {
    await writeFile(path, `﻿${[HEADER.join(','), ...rows.map(line)].join('\r\n')}\r\n`, 'utf8')
    return await readFile(path, 'utf8')
  } finally {
    await rm(directory, { recursive: true })
  }
}

describe('LastPass CSV import through a real file', () => {
  it('keeps a login with its TOTP, multi-line note, nested folder and favorite', async () => {
    const secret = crypto.randomUUID()
    const source = await throughFile([
      ['https://portal.example.test/login', 'operator', secret, 'JBSWY3DPEHPK3PXP', '一行目\n"引用" と, カンマ\n三行目',
        '入口, 本番', 'Work\\Infra', '1'],
    ])

    const batch = importLastPassCsv(source, [])
    const loginRow = batch.rows.find((row) => !row.internal)!
    const login = draftToEntry(importedRowToDraft(loginRow))
    const infra = batch.rows.find((row) => row.internal && row.name === 'Infra')!
    const work = batch.rows.find((row) => row.internal && row.name === 'Work')!

    expect(batch.source).toBe('LastPass')
    expect(loginRow.kind).toBeUndefined()
    expect(login.title).toBe('入口, 本番')
    expect(login.url).toBe('https://portal.example.test/login')
    expect(login.fields.find((field) => field.purpose === 'username')?.value).toBe('operator')
    expect(login.fields.find((field) => field.purpose === 'password')?.value).toBe(secret)
    expect(login.fields.find((field) => field.purpose === 'otp-secret')?.value).toMatch(/^otpauth:\/\/totp\//)
    expect(login.description).toBe('一行目\n"引用" と, カンマ\n三行目')
    expect(login.favorite).toBe(true)
    expect(login.tags).toContain('LastPass取込')
    expect(loginRow.parentId).toBe(infra.id)
    expect(infra.parentId).toBe(work.id)
    expect(work.parentId).toBeNull()
    expect(work.kind).toBe('group')
  })

  it('turns a plain secure note into a note item with its whole body', async () => {
    const body = `合言葉の控え\n"${crypto.randomUUID()}"\n終わり`
    const source = await throughFile([['http://sn', '', '', '', body, '控え', '', '0']])

    const batch = importLastPassCsv(source, [])
    const note = draftToEntry(importedRowToDraft(batch.rows.find((row) => !row.internal)!))

    expect(note.kind).toBe('note')
    expect(note.title).toBe('控え')
    expect(itemFieldValue(note, 'note-body')).toBe(body)
    expect(note.favorite).toBe(false)
  })

  it('maps a credit card note onto a card and keeps the other card lines in the note', async () => {
    const number = `4${'1'.repeat(15)}`
    const extra = ['NoteType:Credit Card', 'Language:ja-JP', 'Name on Card:TARO TEST', 'Type:Visa', `Number:${number}`,
      'Security Code:321', 'Start Date:April,2024', 'Expiration Date:January,2027', 'Notes:家族カード\n二行目'].join('\n')
    const source = await throughFile([['http://sn', '', '', '', extra, 'メインのカード', 'Finance', '1']])

    const batch = importLastPassCsv(source, [])
    const row = batch.rows.find((item) => !item.internal)!
    const card = draftToEntry(importedRowToDraft(row))

    expect(card.kind).toBe('card')
    expect(itemFieldValue(card, 'card-holder')).toBe('TARO TEST')
    expect(itemFieldValue(card, 'card-number')).toBe(number)
    expect(itemFieldValue(card, 'card-cvc')).toBe('321')
    expect(itemFieldValue(card, 'card-expiry')).toBe('01/2027')
    expect(card.description).toContain('Type: Visa')
    expect(card.description).toContain('Start Date: April,2024')
    expect(card.description).toContain('Language: ja-JP')
    expect(card.description).toContain('家族カード\n二行目')
    expect(card.favorite).toBe(true)
    expect(row.parentId).toBe(batch.rows.find((item) => item.internal && item.name === 'Finance')?.id)
  })

  it('keeps an address note as a note without losing a line', async () => {
    const extra = ['NoteType:Address', 'Title:Mr', 'First Name:太郎', 'Last Name:試験', 'Address 1:本町1-2-3',
      'City / Town:大阪市', 'Zip / Postal Code:530-0001', `Phone:{"num":"${'0'.repeat(10)}","ext":"","cc3l":"JPN"}`, 'Notes:裏口から'].join('\n')
    const source = await throughFile([['http://sn', '', '', '', extra, '自宅', '', '0']])

    const note = draftToEntry(importedRowToDraft(importLastPassCsv(source, []).rows[0]))

    expect(note.kind).toBe('note')
    expect(itemFieldValue(note, 'note-body')).toBe(extra)
  })

  it('maps a Wi-Fi note onto a Wi-Fi item', async () => {
    const secret = crypto.randomUUID()
    const extra = ['NoteType:Wi-Fi Password', 'Language:ja-JP', 'SSID:office-net', `Password:${secret}`,
      'Connection Type:ESS', 'Authentication:WPA2PSK', 'Notes:'].join('\n')
    const source = await throughFile([['http://sn', '', '', '', extra, '事務所の無線', '', '0']])

    const wifi = draftToEntry(importedRowToDraft(importLastPassCsv(source, []).rows[0]))

    expect(wifi.kind).toBe('wifi')
    expect(itemFieldValue(wifi, 'wifi-ssid')).toBe('office-net')
    expect(itemFieldValue(wifi, 'wifi-password')).toBe(secret)
    expect(wifi.description).toContain('Connection Type: ESS')
    expect(wifi.description).toContain('Authentication: WPA2PSK')
  })

  it('marks a login already in the vault as a duplicate and leaves it unchecked', async () => {
    const source = await throughFile([['https://portal.example.test/', 'operator', crypto.randomUUID(), '', '', '入口', '', '0']])
    const existing = importBrowserCsv(`url,username,password\nhttps://portal.example.test/,operator,${crypto.randomUUID()}\n`, [])
      .map((row) => draftToEntry(importedRowToDraft(row)))

    const row = importLastPassCsv(source, existing).rows[0]

    expect(row.duplicate).toBe('vault')
    expect(row.included).toBe(false)
  })

  it('tells a LastPass export from a browser export by its header', async () => {
    const source = await throughFile([['https://portal.example.test/', 'operator', crypto.randomUUID(), '', '', '入口', '', '0']])
    expect(isLastPassCsv(source)).toBe(true)
    expect(isLastPassCsv('name,url,username,password,note\n')).toBe(false)
  })

  it('saves every ancestor folder of a chosen item, not only the direct parent', async () => {
    const source = await throughFile([['https://portal.example.test/', 'operator', crypto.randomUUID(), '', '', '入口', 'A\\B\\C', '0']])
    const rows = importLastPassCsv(source, []).rows

    expect(selectedImportRows(rows).filter((row) => row.internal).map((row) => row.name).sort()).toEqual(['A', 'B', 'C'])
  })
})

describe('LastPass through the import dialog router', () => {
  it('reads a LastPass export picked in the import dialog as LastPass, not as a browser CSV', async () => {
    const text = [HEADER.join(','), line(['https://portal.example.test/', 'operator', crypto.randomUUID(), '', 'kept note', 'Portal', 'Work', '1'])].join('\r\n')
    const batch = await importExportFile(new File([text], 'lastpass_export.csv', { type: 'text/csv' }), [])
    expect(batch.source).toBe('LastPass')
    // The folder (grouping) becomes its own group row; the login sits beside it.
    expect(batch.rows.filter((row) => row.kind !== 'group').map((row) => [row.name, row.username])).toEqual([['Portal', 'operator']])
  })
})
