import { mergeSettings, type FieldPurpose, type VaultSettings } from '../../core'
import type { CredentialField, SpaceKind, VaultEntry } from './types'
import { t, tKey } from '../../i18n/translate'

export const ITEM_TEMPLATES_SETTING = 'itemTemplates'

export type ItemTemplateBaseKind = 'login' | 'note'
export type ItemTemplateFieldType = 'text' | 'secret' | 'url' | 'date' | 'number' | 'note'
export type ItemTemplateIcon = 'building' | 'key' | 'note' | 'briefcase' | 'heart' | 'landmark' | 'contact' | 'server'

export interface ItemTemplateField {
  id: string
  label: string
  type: ItemTemplateFieldType
  sensitive: boolean
  autofill: boolean
}

export interface ItemTemplateRecord {
  id: string
  name: string
  icon: ItemTemplateIcon
  baseKind: ItemTemplateBaseKind
  fields: ItemTemplateField[]
  updatedAt: string
  deletedAt?: string
}

export type ItemTemplateInput = Omit<ItemTemplateRecord, 'updatedAt' | 'deletedAt'>

const FIELD_TYPES: readonly ItemTemplateFieldType[] = ['text', 'secret', 'url', 'date', 'number', 'note']
const ICONS: readonly ItemTemplateIcon[] = ['building', 'key', 'note', 'briefcase', 'heart', 'landmark', 'contact', 'server']
const BASE_KINDS: readonly ItemTemplateBaseKind[] = ['login', 'note']
const MAX_TEMPLATES = 100
const MAX_RECORDS = 300
const MAX_FIELDS = 30
const MAX_NAME = 80
const MAX_LABEL = 80

export const ITEM_TEMPLATE_ICON_OPTIONS: ReadonlyArray<{ id: ItemTemplateIcon; label: string }> = [
  { id: 'building', label: tKey('事業所') }, { id: 'key', label: tKey('鍵') }, { id: 'note', label: tKey('書類') }, { id: 'briefcase', label: tKey('仕事') },
  { id: 'heart', label: tKey('医療・福祉') }, { id: 'landmark', label: tKey('金融・行政') }, { id: 'contact', label: tKey('連絡先') }, { id: 'server', label: tKey('システム') },
]

function recordOf(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : null
}

function boundedText(value: unknown, max: number): string | null {
  if (typeof value !== 'string') return null
  const text = value.trim()
  return text.length > 0 && text.length <= max ? text : null
}

function instant(value: unknown): string | null {
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) ? value : null
}

function parseField(value: unknown): ItemTemplateField | null {
  const raw = recordOf(value)
  if (!raw) return null
  const id = boundedText(raw.id, 128)
  const label = boundedText(raw.label, MAX_LABEL)
  if (!id || !label || !FIELD_TYPES.includes(raw.type as ItemTemplateFieldType) ||
      typeof raw.sensitive !== 'boolean' || typeof raw.autofill !== 'boolean') return null
  return { id, label, type: raw.type as ItemTemplateFieldType, sensitive: raw.sensitive, autofill: raw.autofill }
}

function parseRecord(value: unknown): ItemTemplateRecord | null {
  const raw = recordOf(value)
  if (!raw) return null
  const id = boundedText(raw.id, 128)
  const name = boundedText(raw.name, MAX_NAME)
  const updatedAt = instant(raw.updatedAt)
  const deletedAt = raw.deletedAt === undefined ? undefined : instant(raw.deletedAt)
  if (!id || !name || !updatedAt || deletedAt === null || !ICONS.includes(raw.icon as ItemTemplateIcon) ||
      !BASE_KINDS.includes(raw.baseKind as ItemTemplateBaseKind) || !Array.isArray(raw.fields) || raw.fields.length > MAX_FIELDS) return null
  const fields = raw.fields.map(parseField)
  if (fields.some(field => field === null)) return null
  const values = fields as ItemTemplateField[]
  if (new Set(values.map(field => field.id)).size !== values.length) return null
  return { id, name, icon: raw.icon as ItemTemplateIcon, baseKind: raw.baseKind as ItemTemplateBaseKind,
    fields: values, updatedAt, ...(deletedAt ? { deletedAt } : {}) }
}

export function parseItemTemplateRecords(settings: VaultSettings | undefined): ItemTemplateRecord[] {
  const raw = settings?.[ITEM_TEMPLATES_SETTING]
  if (!Array.isArray(raw)) return []
  const records = new Map<string, ItemTemplateRecord>()
  for (const value of raw.slice(0, MAX_RECORDS)) {
    const record = parseRecord(value)
    if (record) records.set(record.id, record)
  }
  return [...records.values()]
}

export function activeItemTemplates(records: readonly ItemTemplateRecord[]): ItemTemplateRecord[] {
  return records.filter(record => !record.deletedAt)
}

export function itemTemplateSettings(records: readonly ItemTemplateRecord[]): VaultSettings {
  return { [ITEM_TEMPLATES_SETTING]: records.map(record => structuredClone(record)) }
}

export function itemTemplateSpaceSettings(space: SpaceKind, records: readonly ItemTemplateRecord[]): Partial<Record<SpaceKind, VaultSettings>> {
  return { [space]: itemTemplateSettings(records) }
}

export function itemTemplateSnapshotForSession<TSession extends object, TSnapshot>(
  expectedSession: TSession,
  currentSession: TSession | null,
  snapshot: TSnapshot,
): TSnapshot | undefined {
  return currentSession === expectedSession ? snapshot : undefined
}

export function mergeItemTemplateRecords(current: VaultSettings | undefined, proposed: readonly ItemTemplateRecord[]): ItemTemplateRecord[] {
  const currentRecords = parseItemTemplateRecords(current)
  return parseItemTemplateRecords(mergeSettings(itemTemplateSettings(proposed), itemTemplateSettings(currentRecords)))
}

export function upsertItemTemplate(records: readonly ItemTemplateRecord[], input: ItemTemplateInput, updatedAt: string): ItemTemplateRecord[] {
  const next = parseRecord({ ...structuredClone(input), updatedAt })
  if (!next) throw new Error(t('型の名前、図柄、欄を確かめてください。'))
  const currentIndex = records.findIndex(record => record.id === next.id)
  if (currentIndex < 0 && activeItemTemplates(records).length >= MAX_TEMPLATES) throw new Error(t('型は{MAX_TEMPLATES}件までです。', { MAX_TEMPLATES }))
  const result = records.map(record => structuredClone(record))
  if (currentIndex < 0) result.push(next)
  else result[currentIndex] = next
  return result
}

export function deleteItemTemplate(records: readonly ItemTemplateRecord[], id: string, deletedAt: string): ItemTemplateRecord[] {
  return records.map(record => record.id === id ? { ...record, updatedAt: deletedAt, deletedAt } : record)
}

export function templateFieldsFor(template: ItemTemplateRecord): CredentialField[] {
  return template.fields.map(field => ({
    id: crypto.randomUUID(), label: field.label, purpose: (field.type === 'secret' ? 'secret' : 'text') as FieldPurpose,
    value: '', sensitive: field.sensitive, autofill: field.autofill,
    templateFieldId: field.id, templateFieldType: field.type,
  }))
}

export function templateInputFromEntry(entry: VaultEntry): ItemTemplateInput {
  const excluded = new Set(['username', 'password', 'otp-secret', 'note-body', 'expiry-notice-days', 'env-registration'])
  const datePurposes = new Set(['card-expiry', 'id-issued', 'id-expiry', 'license-purchased', 'license-expiry'])
  const numberPurposes = new Set(['server-port', 'passkey-sign-count'])
  const fields = entry.fields.filter(field => !excluded.has(field.purpose)).map(field => {
    const type = field.templateFieldType ?? (datePurposes.has(field.purpose) ? 'date'
      : numberPurposes.has(field.purpose) ? 'number' : field.sensitive ? 'secret' : 'text')
    return { id: crypto.randomUUID(), label: field.label, type, sensitive: field.sensitive, autofill: field.autofill }
  })
  return {
    id: crypto.randomUUID(), name: t('{title}の型', { title: entry.title }), icon: entry.kind === 'login' ? 'key' : 'note',
    baseKind: entry.kind === 'login' ? 'login' : 'note', fields,
  }
}
