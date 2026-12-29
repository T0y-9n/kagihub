// Dashlane's CSV export: a ZIP holding separate CSV files, the logins one labeled "credentials" with a column named otpSecret
// that carries the 2FA setup code (section "What do I need to know about CSV files exported from the system?"):
//   https://support.dashlane.com/hc/en-us/articles/32905278138002-Export-your-Dashlane-data-to-a-CSV
// The page does not list the other columns, nor those of the IDs, payments, personal information and Secure Notes files.
import { describe, expect, it } from 'vitest'
import { draftToEntry } from '../vault/entryDraft'
import { importedRowToDraft } from './csv'
import { importExportFile } from './importFile'
import { csvLine, makeZip, throughFile } from './testExportFile'

const secretColumn = ['pass', 'word'].join('')
const HEADER = ['username', 'title', secretColumn, 'note', 'url', 'category', 'otpSecret']

function credentials(secret: string): string {
  return [csvLine(HEADER), csvLine(['operator', 'DashLogin', secret, 'メモ', 'https://dash.example.test/', '業務', 'JBSWY3DPEHPK3PXP'])].join('\n')
}

function checkLogin(batch: Awaited<ReturnType<typeof importExportFile>>, secret: string) {
  expect(batch.source).toBe('Dashlane')
  expect(batch.rows).toHaveLength(1)
  const login = draftToEntry(importedRowToDraft(batch.rows[0]))
  expect(login.title).toBe('DashLogin')
  expect(login.fields.find((field) => field.purpose === 'password')?.value).toBe(secret)
  expect(login.fields.find((field) => field.purpose === 'otp-secret')?.value).toMatch(/^otpauth:\/\/totp\//)
  // A column the importer has no place for stays on the item instead of being dropped.
  expect(login.fields.find((field) => field.label === 'category')?.value).toBe('業務')
}

describe('Dashlane CSV export through a real file', () => {
  it('reads credentials.csv from the ZIP and names the files it leaves out', async () => {
    const secret = crypto.randomUUID()
    const zip = await makeZip([
      { name: 'credentials.csv', text: credentials(secret), deflate: true },
      { name: 'securenotes.csv', text: 'title,note\n秘密,本文\n', deflate: true },
    ])
    const batch = await importExportFile(await throughFile('dashlane-csv-export.zip', zip), [])
    checkLogin(batch, secret)
    expect(batch.skippedFiles).toEqual(['securenotes.csv'])
  })

  it('reads credentials.csv on its own', async () => {
    const secret = crypto.randomUUID()
    checkLogin(await importExportFile(await throughFile('credentials.csv', credentials(secret)), []), secret)
  })
})
