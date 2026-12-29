import type { VaultDocument } from '../../core/types'
import { exportableForMember, parseShareState } from '../sharing/itemShares'
import type { SpaceKind, VaultEntry } from './types'
import { t, tKey } from '../../i18n/translate'

export type FieldReferenceSelector = 'U' | 'P' | 'A' | 'N' | 'T'

export interface FieldReference {
  selector: FieldReferenceSelector
  targetId: string
}

export interface FieldReferenceOptions {
  source?: VaultEntry
  canUse?: (entry: VaultEntry) => boolean
}

const MAX_REFERENCE_DEPTH = 5
const EXACT_REFERENCE = /^\{REF:([UPANT])@I:([^{}]+)\}$/iu
const EMBEDDED_REFERENCE = /\{REF:([UPANT])@I:([^{}]+)\}/giu

const selectorLabels: Record<FieldReferenceSelector, string> = {
  U: tKey('ログインID'),
  P: tKey('パスワード'),
  A: 'URL',
  N: tKey('メモ'),
  T: tKey('名前'),
}

export function parseFieldReference(value: string): FieldReference | null {
  const match = EXACT_REFERENCE.exec(value)
  if (!match) return null
  return { selector: match[1]!.toUpperCase() as FieldReferenceSelector, targetId: match[2]! }
}

export function createFieldReference(selector: FieldReferenceSelector, targetId: string): string {
  return `{REF:${selector}@I:${targetId}}`
}

function targetEntry(entries: readonly VaultEntry[], targetId: string, source: VaultEntry | undefined): VaultEntry {
  const matches = entries.filter((entry) => entry.id === targetId)
  const sameSpace = source ? matches.filter((entry) => entry.space === source.space) : []
  const target = sameSpace.length === 1 ? sameSpace[0] : matches.length === 1 ? matches[0] : undefined
  if (!target) throw new Error(t('参照先の項目がありません'))
  return target
}

function selectedValue(entry: VaultEntry, selector: FieldReferenceSelector): string {
  if (selector === 'A') return entry.url
  if (selector === 'N') return entry.description
  if (selector === 'T') return entry.title
  const purpose = selector === 'U' ? 'username' : 'password'
  return entry.fields.find((field) => field.purpose === purpose)?.value ?? ''
}

function resolve(
  value: string,
  entries: readonly VaultEntry[],
  options: FieldReferenceOptions,
  depth: number,
  visited: ReadonlySet<string>,
): string {
  const reference = parseFieldReference(value)
  if (!reference) return value
  if (depth >= MAX_REFERENCE_DEPTH) throw new Error(t('参照の入れ子は5段までです'))
  const target = targetEntry(entries, reference.targetId, options.source)
  if (options.canUse && !options.canUse(target)) throw new Error(t('参照先の項目は表示・コピーできません'))
  const key = `${target.space}\u0000${target.id}\u0000${reference.selector}`
  if (visited.has(key)) throw new Error(t('参照が輪になっています'))
  const nextVisited = new Set(visited)
  nextVisited.add(key)
  return resolve(selectedValue(target, reference.selector), entries, { ...options, source: target }, depth + 1, nextVisited)
}

export function resolveFieldReference(value: string, entries: readonly VaultEntry[], options: FieldReferenceOptions = {}): string {
  return resolve(value, entries, options, 0, new Set())
}

export function resolveEntryReferences(entry: VaultEntry, entries: readonly VaultEntry[], options: FieldReferenceOptions = {}): VaultEntry {
  const sourceOptions = { ...options, source: entry }
  return {
    ...entry,
    title: resolveFieldReference(entry.title, entries, sourceOptions),
    url: resolveFieldReference(entry.url, entries, sourceOptions),
    description: resolveFieldReference(entry.description, entries, sourceOptions),
    fields: entry.fields.map((field) => ({ ...field, value: resolveFieldReference(field.value, entries, sourceOptions) })),
  }
}

/** Secret-use boundaries omit an entry whose references cannot all be resolved instead of forwarding the REF text. */
export function resolveUsableEntryReferences(entries: readonly VaultEntry[], options: Omit<FieldReferenceOptions, 'source'> = {}): VaultEntry[] {
  return entries.flatMap((entry) => {
    try { return [resolveEntryReferences(entry, entries, options)] }
    catch { return [] }
  })
}

export function referenceEntryKey(entry: Pick<VaultEntry, 'space' | 'id'>): string {
  return `${entry.space}\u0000${entry.id}`
}

/** Builds the reveal/copy allowlist from the same encrypted settings used by export. */
export function exportableReferenceEntryKeys(
  entries: readonly VaultEntry[], documents: Partial<Record<SpaceKind, VaultDocument>>, memberId: string,
): ReadonlySet<string> {
  const keys = new Set<string>()
  for (const space of ['shared', 'personal'] as const) {
    const document = documents[space]
    if (!document) continue
    const candidates = entries.filter((entry) => entry.space === space)
    for (const entry of exportableForMember([...candidates], parseShareState(document.settings), memberId)) {
      keys.add(referenceEntryKey(entry))
    }
  }
  return keys
}

export function fieldReferenceLabel(value: string, entries: readonly VaultEntry[], source?: VaultEntry): { targetId: string; label: string } | null {
  const reference = parseFieldReference(value)
  if (!reference) return null
  const target = targetEntry(entries, reference.targetId, source)
  return { targetId: target.id, label: t('〈{title}〉の{value}を使用', { title: target.title, value: t(selectorLabels[reference.selector]) }) }
}

function entryValues(entry: VaultEntry): string[] {
  return [entry.title, entry.url, entry.description, ...entry.fields.map((field) => field.value)]
}

export function referencingEntries(entries: readonly VaultEntry[], targetId: string): VaultEntry[] {
  return entries.filter((entry) => entryValues(entry).some((value) => parseFieldReference(value)?.targetId === targetId))
}

export function rewriteFieldReferenceIds(value: string, idMap: ReadonlyMap<string, string>): { value: string; missingIds: string[] } {
  const missing = new Set<string>()
  const rewritten = value.replace(EMBEDDED_REFERENCE, (whole, selector: string, targetId: string) => {
    const mapped = idMap.get(targetId)
    if (!mapped) { missing.add(targetId); return whole }
    return `{REF:${selector}@I:${mapped}}`
  })
  return { value: rewritten, missingIds: [...missing] }
}
