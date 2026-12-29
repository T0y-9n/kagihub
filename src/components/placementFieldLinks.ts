import { parsePlacementLabel, placementLabelFor, SERVER_INSTALL_DEST_RE } from '../features/vault/serverInstallDest'
import type { CredentialField, VaultEntry } from '../features/vault/types'

export function isPlacementField(field: CredentialField): boolean {
  return field.label === /* i18n-data */ '配置先 ' || parsePlacementLabel(field.label) !== null
}

function sourceFieldsFromEntry(entry: VaultEntry): CredentialField[] {
  const primaryLabels: Partial<Record<CredentialField['purpose'], string>> = {
    username: /* i18n-data */ 'ログインID', password: /* i18n-data */ 'パスワード', 'otp-secret': /* i18n-data */ 'ワンタイムコード (TOTP)',
  }
  const primaryFields = (['username', 'password', 'otp-secret'] as const).flatMap((purpose) => {
    const field = entry.fields.find((candidate) => candidate.purpose === purpose)
    const label = primaryLabels[purpose]
    return field && label ? [{ ...field, label }] : []
  })
  return [...primaryFields, ...entry.fields.filter((field) =>
    !isPlacementField(field) && field.purpose !== 'username' && field.purpose !== 'password' && field.purpose !== 'otp-secret')]
}

function resolvePlacementSource(entry: VaultEntry, sourceLabel: string, normalizedSources: CredentialField[]): CredentialField | undefined {
  const storedMatches = entry.fields.filter((field) => !isPlacementField(field) &&
    field.label.normalize('NFKC') === sourceLabel.normalize('NFKC'))
  if (storedMatches.length > 1 || (storedMatches.length === 1 && storedMatches[0]!.purpose === 'otp-secret')) return undefined
  if (storedMatches.length === 1) {
    return normalizedSources.find((source) => source.id === storedMatches[0]!.id)
  }
  return undefined
}

export function additionalFieldsFromEntry(entry?: VaultEntry): CredentialField[] {
  const fields = entry?.fields
    .filter((field) => field.purpose !== 'username' && field.purpose !== 'password' && field.purpose !== 'otp-secret')
    .map((field) => ({ ...field })) ?? []
  const sourceFields = entry ? sourceFieldsFromEntry(entry) : []
  return fields.map((field) => {
    const sourceLabel = parsePlacementLabel(field.label)
    if (sourceLabel === null) return field
    const source = entry ? resolvePlacementSource(entry, sourceLabel, sourceFields) : undefined
    return source ? { ...field, label: placementLabelFor(source.label) } : { ...field, label: /* i18n-data */ '配置先 ' }
  })
}

export function placementLinksFromEntry(entry?: VaultEntry): Record<string, string> {
  if (!entry) return {}
  const sourceFields = sourceFieldsFromEntry(entry)
  return Object.fromEntries(entry.fields.flatMap((field) => {
    const sourceLabel = parsePlacementLabel(field.label)
    if (sourceLabel === null) return []
    const source = resolvePlacementSource(entry, sourceLabel, sourceFields)
    return source ? [[field.id, source.id]] : []
  }))
}

export function renameSourceAndPlacementLabels(
  fields: CredentialField[],
  placementLinks: Record<string, string>,
  sourceId: string,
  nextLabel: string,
  allSourceFields: CredentialField[],
): CredentialField[] {
  const source = fields.find((field) => field.id === sourceId)
  if (!source || isPlacementField(source)) return fields
  const oldLabel = source.label.normalize('NFKC')
  const normalizedLabel = nextLabel.normalize('NFKC')
  const uniqueOldLabel = allSourceFields.filter((field) => field.label.normalize('NFKC') === oldLabel).length === 1
  const uniqueNewLabel = nextLabel.length > 0 && normalizedLabel.trim() === normalizedLabel &&
    allSourceFields.filter((field) => field.id !== sourceId && field.label.normalize('NFKC') === normalizedLabel).length === 0
  const nextPlacementLabel = uniqueNewLabel ? placementLabelFor(nextLabel) : /* i18n-data */ '配置先 '
  return fields.map((field) => {
    const label = parsePlacementLabel(field.label)
    const linkedToSource = placementLinks[field.id] === sourceId
    const matchesUniqueOldLabel = uniqueOldLabel && label?.normalize('NFKC') === oldLabel
    return linkedToSource || matchesUniqueOldLabel ? { ...field, label: nextPlacementLabel } : field
  })
}

export function hasPlacementNameCollision(
  fields: CredentialField[],
  sourceFields: CredentialField[],
  sourceId: string,
  nextLabel: string,
): boolean {
  const normalizedLabel = nextLabel.normalize('NFKC')
  const collidesWithSource = sourceFields.some((field) => field.id !== sourceId &&
    field.label.normalize('NFKC') === normalizedLabel)
  return collidesWithSource && fields.some((field) =>
    parsePlacementLabel(field.label)?.normalize('NFKC') === normalizedLabel)
}

export function canAddFieldWithName(
  fields: CredentialField[],
  sourceFields: CredentialField[],
  fieldLabel: string,
  placementLinks: Record<string, string>,
  allowedSourceId?: string,
): boolean {
  const label = parsePlacementLabel(fieldLabel) ?? fieldLabel
  const normalizedLabel = label.normalize('NFKC')
  const destinations = fields.filter((field) =>
    parsePlacementLabel(field.label)?.normalize('NFKC') === normalizedLabel)
  if (destinations.length === 0) return true
  if (allowedSourceId === undefined) return false
  const matches = sourceFields.filter((field) => field.label.normalize('NFKC') === normalizedLabel)
  return matches.length === 1 && matches[0]!.id === allowedSourceId &&
    destinations.every((field) => placementLinks[field.id] === allowedSourceId)
}

export function isValidPlacementField(field: CredentialField, sourceFields: CredentialField[]): boolean {
  const label = parsePlacementLabel(field.label)
  if (label === null || field.sensitive || field.purpose !== 'text' || !SERVER_INSTALL_DEST_RE.test(field.value.normalize('NFKC'))) return false
  const matches = sourceFields.filter((source) => source.label.normalize('NFKC') === label.normalize('NFKC'))
  return matches.length === 1 && matches[0]!.purpose !== 'otp-secret'
}

export function removeSourceAndPlacementFields(
  fields: CredentialField[],
  placementLinks: Record<string, string>,
  sourceId: string,
): CredentialField[] {
  const source = fields.find((field) => field.id === sourceId)
  if (!source || isPlacementField(source)) return fields
  return fields.filter((field) => field.id !== sourceId).map((field) =>
    placementLinks[field.id] === sourceId ? { ...field, label: /* i18n-data */ '配置先 ' } : field)
}
