import { getLocale } from '../../i18n/translate'
import type { AuditIgnore, AuditKind, AutoTypeRule, BrowserFillPreference, CategoryPlacement, EntryAttachment, EntryKind, EntrySearchTerms, FieldPurpose, ItemFieldPurpose, SignInProvider, SignInWith, SiteRotation, TemplateFieldType, UrlRule } from '../../core/types'

export type { AuditIgnore, AuditKind, BrowserFillPreference, EntryAttachment, EntryKind, ItemFieldPurpose, SignInProvider, SignInWith }
export type SpaceKind = 'shared' | 'personal'
export type ViewMode = 'simple' | 'advanced'
export type Environment = 'local' | 'lan' | 'cloud' | 'customer' | 'other'

export interface CredentialField {
  id: string
  label: string
  purpose: FieldPurpose
  value: string
  sensitive: boolean
  autofill: boolean
  templateFieldId?: string
  templateFieldType?: TemplateFieldType
}

export interface VaultEntry extends EntrySearchTerms, CategoryPlacement {
  /** Hidden from daily use while retained in the encrypted vault. */
  archived?: boolean
  /** Security findings hidden by the person. Missing on older vault entries. */
  auditIgnore?: AuditIgnore
  /** Folders only: kept on screen while this device is in travel mode. Missing means not marked. */
  travelSafe?: boolean
  /** Not for folders: ask for the vault passphrase (or Windows Hello) before secrets are shown, copied or filled. Missing means not marked. */
  reprompt?: boolean
  /** Shared items only: members who cannot write the shared space may fill it in but never see its secret values. Missing means not marked. */
  fillOnly?: boolean
  siteRotation?: SiteRotation
  /** One-way links to items in the same encrypted space. Incoming links are derived when displayed. */
  relatedIds?: string[]
  /** Passwordless sign-in through an external provider. Missing on older vaults. */
  signInWith?: SignInWith
  /** Missing on vaults saved before per-item browser treatment was introduced. */
  browserFill?: BrowserFillPreference
  /** Files attached to the item (references only; see core EntryAttachment). */
  attachments?: EntryAttachment[]
  templateId?: string
  id: string
  parentId: string | null
  kind: EntryKind
  title: string
  /** Line icon chosen by the person (an id from iconCatalog.ts). Absent = guessed from title and URL. */
  icon?: string
  /** Palette color id from entryColor.ts (KeePass BackgroundColor). Missing means no color. */
  color?: string
  /**
   * Picked image shown instead of the line icon: the SHA-256 of a 64x64 image kept in the space's
   * `settings.attachmentBlobs` (see customIcons.ts). Missing on older vaults and on items without one.
   */
  customIcon?: string
  /** When the password value last changed (ISO). Absent = never recorded; the update deadline then counts from updatedAt. */
  passwordChangedAt?: string
  /** Days a password may stay unchanged. Absent = the default (90); 0 = no deadline. */
  passwordMaxAgeDays?: number
  /** Optional ISO 8601 calendar date. Missing means that this item does not expire. */
  expiresAt?: string
  description: string
  environment: Environment
  ownerLabel: string
  url: string
  /** Complete encrypted URL rules retained for Auto-Type and advanced matching. */
  urlRules?: UrlRule[]
  /** HTTPS identity-provider origins a multi-stage / OAuth login may pass through. */
  idpOrigins?: string[]
  fields: CredentialField[]
  autoTypeRules?: AutoTypeRule[]
  tags: string[]
  favorite: boolean
  /** Missing on items saved before creation dates were kept. */
  createdAt?: string
  updatedAt: string
  lastUsedAt?: string
  space: SpaceKind
}

export interface EntryDraft extends EntrySearchTerms {
  id?: string
  parentId: string | null
  kind: EntryKind
  templateId?: string
  title: string
  url: string
  username: string
  password: string
  /** Canonical `otpauth://totp/...` URI, or '' for no TOTP. */
  totp?: string
  /** User-added fields shown only after choosing "Add field". For non-login items: other fields kept as they
   * are. */
  additionalFields?: CredentialField[]
  /** The non-login item values, by purpose. Ignored for logins and groups. */
  itemValues?: Partial<Record<ItemFieldPurpose, string>>
  /** Files prepared by an import. Ordinary edits keep the saved files instead. */
  attachments?: EntryAttachment[]
  idpOrigins?: string[]
  description: string
  environment: Environment
  ownerLabel: string
  tags: string
  favorite: boolean
  space: SpaceKind
  expiresAt?: string
  relatedIds?: string[]
  signInWith?: SignInWith
  browserFill?: BrowserFillPreference
  autoTypeRule?: AutoTypeRule
  urlRules?: UrlRule[]
  /** Folders only. Undefined keeps the saved mark. */
  travelSafe?: boolean
  /** Shared non-folder items only. Undefined keeps the saved mark. */
  fillOnly?: boolean
  /** Not for folders. Undefined keeps the saved color, '' removes it, a palette id sets it. */
  color?: string
  /** Not for folders. Undefined keeps the saved mark; true sets it, false removes it. */
  reprompt?: boolean
}

export interface VaultTreeNode extends VaultEntry {
  children: VaultTreeNode[]
}

export function activeVaultEntries(entries: readonly VaultEntry[]): VaultEntry[] {
  return entries.filter((entry) => !entry.archived)
}

export function buildTree(entries: VaultEntry[]): VaultTreeNode[] {
  const nodes = new Map<string, VaultTreeNode>(entries.map((entry) => [entry.id, { ...entry, children: [] }]))
  const roots: VaultTreeNode[] = []
  for (const node of nodes.values()) {
    const parent = node.parentId ? nodes.get(node.parentId) : undefined
    if (parent) parent.children.push(node)
    else roots.push(node)
  }
  const sort = (items: VaultTreeNode[]) => {
    items.sort((a, b) => a.title.localeCompare(b.title, getLocale()))
    items.forEach((item) => sort(item.children))
  }
  sort(roots)
  return roots
}

export function getEntryPath(entries: readonly VaultEntry[], entryId: string): VaultEntry[] {
  return getIndexedEntryPath(new Map(entries.map((entry) => [entry.id, entry])), entryId)
}

export function getIndexedEntryPath(byId: ReadonlyMap<string, VaultEntry>, entryId: string): VaultEntry[] {
  const path: VaultEntry[] = []
  const seen = new Set<string>()
  let current = byId.get(entryId)
  while (current && !seen.has(current.id)) {
    path.unshift(current)
    seen.add(current.id)
    current = current.parentId ? byId.get(current.parentId) : undefined
  }
  return path
}

export function displayPath(entries: readonly VaultEntry[], entryId: string): string {
  return getEntryPath(entries, entryId).map((entry) => entry.title).join(' / ')
}

export function entryField(entry: VaultEntry, purpose: CredentialField['purpose']): string {
  return entry.fields.find((field) => field.purpose === purpose)?.value ?? ''
}
