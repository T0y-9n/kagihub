import type { VaultEntry } from '../vault/types'
import { importCxf } from '../credentialExchange/cxf'
import { importBitwardenJson } from './bitwardenJson'
import { importLastPassCsv, isLastPassCsv } from './lastPassCsv'
import { importBrowserCsv, normalizeHeader, parseCsv, type ImportedBatch } from './csv'
import { asRecord } from './importRows'
import { importKeeperCsv, importKeeperJson, isKeeperHeader, isKeeperJson } from './keeper'
import { importNordPassCsv, isNordPassHeader } from './nordPassCsv'
import { importOnePassword1pux, readZip } from './onePassword1pux'
import { PROTON_DATA_JSON, PROTON_DATA_PGP, PROTON_ENCRYPTED_MESSAGE, importProtonPassCsv, importProtonPassJson, isProtonPassHeader, isProtonPassJson } from './protonPass'
import { t } from '../../i18n/translate.ts'

// The one entry point of the import dialog: picks the reader from the file name and its content.
// Dashlane: https://support.dashlane.com/hc/en-us/articles/32905278138002-Export-your-Dashlane-data-to-a-CSV
// (a ZIP of CSV files; the logins file is "credentials" and has an otpSecret column). The page does not give the
// columns of its other files, so those are named back to the user instead of being guessed at.

const MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
const MAX_TEXT_BYTES = 20 * 1024 * 1024
const decoder = new TextDecoder()

export interface ImportFileOptions {
  /** Keeper's CSV may come without its header row; nothing in the file says it is Keeper's then. */
  keeperCsvWithoutHeader?: boolean
}

function dashlaneCsv(text: string, existing: VaultEntry[], skippedFiles: string[] = []): ImportedBatch {
  return { rows: importBrowserCsv(text, existing, { keepOtherColumns: true }), attachmentBlobs: [], skippedTrashed: 0, attachmentsSkipped: 0,
    source: 'Dashlane', ...(skippedFiles.length ? { skippedFiles } : {}) }
}

async function importZip(file: File, existing: VaultEntry[]): Promise<ImportedBatch> {
  if (file.size > MAX_ARCHIVE_BYTES) throw new Error(t('ZIPは{value}MB以下にしてください。', { value: MAX_ARCHIVE_BYTES / 1024 / 1024 }))
  const files = await readZip(new Uint8Array(await file.arrayBuffer()))
  if (files.has(PROTON_DATA_PGP)) throw new Error(t(PROTON_ENCRYPTED_MESSAGE))
  const protonData = files.get(PROTON_DATA_JSON)
  if (protonData) return importProtonPassJson(decoder.decode(protonData), existing)
  const baseName = (path: string) => path.split('/').pop() ?? path
  const csvFiles = [...files.keys()].filter((path) => /\.csv$/i.test(path))
  const credentials = csvFiles.find((path) => /^credentials/i.test(baseName(path)))
  if (credentials) {
    return dashlaneCsv(decoder.decode(files.get(credentials)!), existing, csvFiles.filter((path) => path !== credentials).map(baseName))
  }
  throw new Error(t('このZIPは読めません。Dashlane の CSV の書き出しか、Proton Pass の暗号化しない書き出しを選んでください。'))
}

function importJson(text: string, existing: VaultEntry[]): ImportedBatch {
  if (new Blob([text]).size > 20 * 1024 * 1024) throw new Error(t('JSONは20MB以下にしてください。'))
  let root: Record<string, unknown> | null = null
  try { root = asRecord(JSON.parse(text)) } catch { /* Bitwarden's reader explains what a readable file is. */ }
  if (root && isProtonPassJson(root)) return importProtonPassJson(text, existing)
  if (root && isKeeperJson(root)) return importKeeperJson(root, existing)
  return importBitwardenJson(text, existing)
}

function importCsv(text: string, existing: VaultEntry[], options: ImportFileOptions): ImportedBatch {
  if (options.keeperCsvWithoutHeader) return importKeeperCsv(text, existing)
  const header = parseCsv(text, { firstRecordOnly: true })[0] ?? []
  if (isKeeperHeader(header)) return importKeeperCsv(text, existing)
  if (isLastPassCsv(text)) return importLastPassCsv(text, existing)
  if (isNordPassHeader(header)) return importNordPassCsv(text, existing)
  if (isProtonPassHeader(header)) return importProtonPassCsv(text, existing)
  if (header.map(normalizeHeader).includes('otpsecret')) return dashlaneCsv(text, existing)
  return { rows: importBrowserCsv(text, existing), attachmentBlobs: [], skippedTrashed: 0, attachmentsSkipped: 0, source: 'CSV' }
}

export async function importExportFile(file: File, existing: VaultEntry[], options: ImportFileOptions = {}): Promise<ImportedBatch> {
  const lowerName = file.name.toLowerCase()
  if (lowerName.endsWith('.1pux')) return importOnePassword1pux(file, existing)
  if (lowerName.endsWith('.pgp')) throw new Error(t(PROTON_ENCRYPTED_MESSAGE))
  if (lowerName.endsWith('.zip')) return importZip(file, existing)
  // The readers check their own, partly smaller, limits; this one keeps a huge file from being loaded at all.
  if (file.size > MAX_TEXT_BYTES) throw new Error(t('ファイルは{value}MB以下にしてください。', { value: MAX_TEXT_BYTES / 1024 / 1024 }))
  const text = await file.text()
  if (lowerName.endsWith('.cxf')) return importCxf(text, existing)
  if (lowerName.endsWith('.json') || text.trimStart().startsWith('{')) {
    try {
      const candidate = JSON.parse(text) as Record<string, unknown>
      if (candidate.exporterRpId !== undefined && Array.isArray(candidate.accounts)) return importCxf(text, existing)
    } catch { /* The ordinary JSON importer reports malformed JSON below. */ }
  }
  if (lowerName.endsWith('.json') || text.trimStart().startsWith('{')) return importJson(text, existing)
  return importCsv(text, existing, options)
}
