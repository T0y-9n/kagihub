import type { VaultEntry } from '../vault/types'
import { markDuplicates } from './bitwardenJson'
import { normalizeHeader, parseCsv, type ImportedBatch, type ImportedLogin } from './csv'
import { extraField, folderTree, kindRow, loginRow, readTotp } from './importRows'
import { t, tKey } from '../../i18n/translate.ts'

// NordPass CSV, columns as in NordPass's own template:
// https://support.nordpass.com/hc/en-us/articles/360002377217-How-to-organize-CSV-file-for-import-to-NordPass
// name, url, username, password, note, cardholdername, cardnumber, cvc, expirydate, zipcode, folder,
// full_name, phone_number, email, address1, address2, city, country, state, totp, shared_folder
// The file has no type column: a row is a card when it has card values, an identity when it has personal
// values and no login values, a login when it has a URL, username or password, otherwise a secure note.

const TAG = tKey('NordPass取込')
const KNOWN = ['name', 'url', 'username', 'password', 'note', 'cardholdername', 'cardnumber', 'cvc', 'expirydate', 'zipcode', 'folder',
  'fullname', 'phonenumber', 'email', 'address1', 'address2', 'city', 'country', 'state', 'totp', 'sharedfolder']

/** True when the CSV header is NordPass's (its card and personal columns are its own). */
export function isNordPassHeader(headers: readonly string[]): boolean {
  const names = new Set(headers.map(normalizeHeader))
  return ['cardholdername', 'cardnumber', 'fullname', 'phonenumber'].every((name) => names.has(name))
}

export function importNordPassCsv(text: string, existing: VaultEntry[]): ImportedBatch {
  if (new Blob([text]).size > 5 * 1024 * 1024) throw new Error(t('CSVは5MB以下にしてください。'))
  const table = parseCsv(text)
  if (table.length < 2) throw new Error(t('取り込める項目がありません。'))
  if (table.length > 10_001) throw new Error(t('一度に取り込めるのは10,000件までです。'))
  const headers = table[0].map(normalizeHeader)
  const others = table[0].map((label, index) => ({ label: label.replace(/^\ufeff/, '').trim(), index }))
    .filter(({ index }) => !KNOWN.includes(headers[index]))
  const rows: ImportedLogin[] = []
  const folder = folderTree(rows, t(TAG))
  for (const cells of table.slice(1)) {
    const get = (name: string) => { const index = headers.indexOf(name); return index < 0 ? '' : cells[index] ?? '' }
    const name = get('name').trim()
    const note = get('note')
    const parentId = folder([get('folder') || get('sharedfolder')])
    const kept = others.flatMap(({ label, index }) => extraField(label, cells[index] ?? ''))
    if (get('cardnumber').trim() || get('cardholdername').trim()) {
      rows.push(kindRow(t(TAG), 'card', name, { 'card-holder': get('cardholdername'), 'card-number': get('cardnumber'), 'card-cvc': get('cvc'),
        'card-expiry': get('expirydate') }, note, parentId, [...extraField(t('郵便番号'), get('zipcode')), ...kept]))
      continue
    }
    const address = [get('address1'), get('address2'), get('city'), get('state'), get('zipcode'), get('country')].map((part) => part.trim()).filter(Boolean).join(' ')
    const personal = [get('fullname'), get('phonenumber'), get('email'), address].some((value) => value.trim())
    const login = [get('url'), get('username'), get('password'), get('totp')].some((value) => value.trim())
    if (personal && !login) {
      rows.push(kindRow(t(TAG), 'identity', name, { 'id-name': get('fullname') }, note, parentId,
        [...extraField(t('電話'), get('phonenumber')), ...extraField(t('メールアドレス'), get('email')), ...extraField(t('住所'), address), ...kept]))
    } else if (login) {
      rows.push(loginRow(t(TAG), { name, urls: [get('url')], username: get('username'), password: get('password'),
        totp: readTotp(get('totp'), name, get('username')), note, parentId,
        extraFields: [...extraField(t('メールアドレス'), get('email')), ...extraField(t('氏名'), get('fullname')), ...extraField(t('電話'), get('phonenumber')),
          ...extraField(t('住所'), address), ...kept] }))
    } else {
      rows.push(kindRow(t(TAG), 'note', name, { 'note-body': note }, '', parentId, kept))
    }
  }
  if (rows.every((row) => row.internal)) throw new Error(t('取り込める項目がありません。'))
  markDuplicates(rows, existing)
  return { rows, attachmentBlobs: [], skippedTrashed: 0, attachmentsSkipped: 0, source: 'NordPass' }
}
