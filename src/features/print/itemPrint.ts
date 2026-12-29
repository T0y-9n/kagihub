import { isFillOnlySecretField } from '../vault/fillOnly'
import { isItemKind, itemChoiceText, kindLabel } from '../vault/itemKinds'
import { resolveEntryReferences, type FieldReferenceOptions } from '../vault/fieldReferences'
import { displayPath, type CredentialField, type VaultEntry } from '../vault/types'

/** What a hidden value prints as. */
export const PRINT_MASK = '●●●'

export interface PrintedRow { label: string; value: string; masked: boolean }

/** One item as it appears on paper. Built in memory only; never stored. */
export interface PrintedItem {
  id: string
  title: string
  kindLabel: string
  path: string
  url: string
  rows: PrintedRow[]
  noteLines: string[]
  tags: string[]
  updatedAt: string
}

export interface ItemPrintOptions {
  /** True only when the person ticked "print the passwords too" in the print dialog. */
  revealSecrets: boolean
  canUse?: FieldReferenceOptions['canUse']
}

// Never on paper: private keys cannot be typed back from a print, and the CSV export leaves them out too.
const NEVER_PRINTED = new Set<CredentialField['purpose']>(['ssh-private-key', 'passkey-private-key', 'env-registration'])

function printedRow(kind: VaultEntry['kind'], field: CredentialField, reveal: boolean): PrintedRow {
  const secret = isFillOnlySecretField(field)
  return secret && !reveal ? { label: field.label, value: PRINT_MASK, masked: true } : { label: field.label, value: isItemKind(kind) ? itemChoiceText(kind, field.purpose, field.value) : field.value, masked: false }
}

/** Builds the paper copy of the chosen items in the order given. Folders are skipped. */
export function buildItemPrintSheets(selected: readonly VaultEntry[], allEntries: readonly VaultEntry[], options: ItemPrintOptions): PrintedItem[] {
  return selected.filter(entry => entry.kind !== 'group').map((entry) => {
    let resolved = entry
    // A reference the member may not use keeps its raw placeholder rather than leaking the target.
    try { resolved = resolveEntryReferences(entry, allEntries, { canUse: options.canUse }) } catch { /* keep the stored text */ }
    const spaceEntries = allEntries.filter(item => item.space === entry.space)
    return {
      id: entry.id,
      title: resolved.title,
      kindLabel: kindLabel(entry.kind),
      path: displayPath(spaceEntries, entry.id),
      url: resolved.url,
      rows: resolved.fields.filter(field => field.value.length > 0 && !NEVER_PRINTED.has(field.purpose))
        .map(field => printedRow(entry.kind, field, options.revealSecrets)),
      noteLines: resolved.description ? resolved.description.split(/\r?\n/u) : [],
      tags: [...entry.tags],
      updatedAt: entry.updatedAt,
    }
  })
}
