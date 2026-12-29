import type { VaultEntry } from '../vault/types'
import {
  KEY_VAULT_KDBX_METADATA_FIELD, KEY_VAULT_KDBX_SIGNIN_ACCOUNT_FIELD, KEY_VAULT_KDBX_SIGNIN_WITH_FIELD,
  type KeePassDocument, type KeePassEntry,
} from './keepass'
import { normalizeTitle } from './keepass-merge'
import { t } from '../../i18n/translate.ts'

/**
 * Compare a KeePass file with the whole vault (both spaces, any folder) without saving anything, so the
 * person can tell what would be lost if the KeePass file were deleted. Unlike the import preview, which
 * looks in one space for the same path, this finds moved and renamed items and compares the values.
 * An unsure match is reported as missing or different, never as saved. Rows carry no secret value.
 */

export type CompareStatus = 'saved' | 'incomplete' | 'different' | 'missing' | 'empty'
export type CompareLack = 'url' | 'notes' | 'otp' | 'custom' | 'attachments'

export interface CompareRow {
  uuid: string
  title: string
  fullPath: string
  status: CompareStatus
  /** Kinds of content the matched vault item does not hold. Filled for `incomplete` and `different`. */
  lacks: CompareLack[]
  /** For `different`: the side whose item was changed later (any change, not only the password). */
  changedLater?: 'keepass' | 'vault'
}

export interface CompareResult {
  rows: CompareRow[]
  counts: { total: number; saved: number; incomplete: number; different: number; missing: number; empty: number; recycleBin: number }
}

const INTERNAL_FIELDS = new Set([KEY_VAULT_KDBX_METADATA_FIELD, KEY_VAULT_KDBX_SIGNIN_WITH_FIELD, KEY_VAULT_KDBX_SIGNIN_ACCOUNT_FIELD])

const text = (value: string) => value.replace(/\r\n?/g, '\n').trim()
const account = (value: string) => value.trim().toLowerCase()

function host(url: string): string {
  const trimmed = url.trim()
  if (!trimmed) return ''
  try { return new URL(trimmed.includes('://') ? trimmed : `https://${trimmed}`).hostname.toLowerCase().replace(/^www\./u, '') } catch { return trimmed.toLowerCase() }
}

function otpSecret(value: string): string {
  try { return (new URL(value).searchParams.get('secret') ?? value).replace(/[\s=]/g, '').toUpperCase() } catch { return value.trim() }
}

interface Candidate {
  entry: VaultEntry
  title: string
  hosts: Set<string>
  values: Set<string>
  accounts: Set<string>
  texts: string[]
}

function candidateOf(entry: VaultEntry): Candidate {
  const values = entry.fields.map((field) => field.value).filter(Boolean)
  return {
    entry, title: normalizeTitle(entry.title),
    hosts: new Set([entry.url, ...(entry.urlRules ?? []).map((rule) => rule.url)].map(host).filter(Boolean)),
    values: new Set(values), accounts: new Set(values.map(account)), texts: [entry.description, ...values].map(text),
  }
}

function lacksOf(source: KeePassEntry, candidate: Candidate): CompareLack[] {
  const lacks: CompareLack[] = []
  const urls = [source.url, ...source.extraUrls].map(host).filter(Boolean)
  if (urls.some((item) => !candidate.hosts.has(item))) lacks.push('url')
  const notes = text(source.notes)
  // The import puts notes inside the description; in any other field only the whole value counts.
  if (notes && !text(candidate.entry.description).includes(notes) && !candidate.texts.includes(notes)) lacks.push('notes')
  const secrets = candidate.entry.fields.filter((field) => field.purpose === 'otp-secret').map((field) => otpSecret(field.value))
  if (source.otpError || (source.otp && !secrets.includes(otpSecret(source.otp)))) lacks.push('otp')
  if (source.custom.some((field) => !INTERNAL_FIELDS.has(field.key) && text(field.value) && !candidate.texts.includes(text(field.value)))) lacks.push('custom')
  const held = candidate.entry.attachments ?? []
  // A file whose bytes were read is compared by content; otherwise only its name is known, which proves nothing.
  const files = source.attachmentFiles ?? source.attachments.map((name) => ({ name, prepared: undefined }))
  if (files.some((file) => !file.prepared || !held.some((item) => item.sha256 === file.prepared!.attachment.sha256))) lacks.push('attachments')
  return lacks
}

function isEmpty(source: KeePassEntry): boolean {
  return !source.username && !source.password && ![source.url, ...source.extraUrls].some((url) => url.trim()) && !text(source.notes) && !source.otp && !source.otpError
    && source.attachments.length === 0 && !source.custom.some((field) => text(field.value))
}

export function compareKeePassWithVault(document: KeePassDocument, vault: readonly VaultEntry[]): CompareResult {
  const candidates = vault.filter((entry) => entry.kind !== 'group').map(candidateOf)
  const active = document.entries.filter((entry) => !entry.inRecycleBin)
  const rows = active.map((source): CompareRow => {
    const base = { uuid: source.uuid, title: source.title || t('(無題)'), fullPath: [...source.groupPath, source.title || t('(無題)')].join(' / ') }
    if (isEmpty(source)) return { ...base, status: 'empty', lacks: [] }
    const title = normalizeTitle(source.title)
    const hosts = [source.url, ...source.extraUrls].map(host).filter(Boolean)
    const user = account(source.username)
    // The same place (name or site) and the same account. An item with no account is matched by place alone.
    const related = candidates.filter((candidate) => ((title && candidate.title === title) || hosts.some((item) => candidate.hosts.has(item)))
      && (!user || candidate.accounts.has(user)))
    const samePassword = source.password ? related.filter((candidate) => candidate.values.has(source.password)) : related
    if (samePassword.length > 0) {
      const lacks = samePassword.map((candidate) => lacksOf(source, candidate)).reduce((best, next) => next.length < best.length ? next : best)
      return { ...base, status: lacks.length > 0 ? 'incomplete' : 'saved', lacks }
    }
    if (related.length === 0) return { ...base, status: 'missing', lacks: [] }
    const nearest = related.map((candidate) => ({ candidate, lacks: lacksOf(source, candidate) })).reduce((best, next) => next.lacks.length < best.lacks.length ? next : best)
    const theirs = Date.parse(source.modified ?? ''), ours = Date.parse(nearest.candidate.entry.updatedAt)
    return { ...base, status: 'different', lacks: nearest.lacks,
      ...(Number.isFinite(theirs) && Number.isFinite(ours) && theirs !== ours ? { changedLater: theirs > ours ? 'keepass' as const : 'vault' as const } : {}) }
  })
  const count = (status: CompareStatus) => rows.filter((row) => row.status === status).length
  return { rows, counts: { total: rows.length, saved: count('saved'), incomplete: count('incomplete'), different: count('different'),
    missing: count('missing'), empty: count('empty'), recycleBin: document.entries.length - active.length } }
}

/** The same document narrowed to the missing items and the folders they sit in, for the normal import preview. */
export function missingOnlyDocument(document: KeePassDocument, result: CompareResult): KeePassDocument {
  const missing = new Set(result.rows.filter((row) => row.status === 'missing').map((row) => row.uuid))
  const entries = document.entries.filter((entry) => !entry.inRecycleBin && missing.has(entry.uuid))
  const groups = document.groups.filter((group) => !group.inRecycleBin
    && entries.some((entry) => group.path.every((part, index) => entry.groupPath[index] === part)))
  return { ...document, entries, groups }
}
