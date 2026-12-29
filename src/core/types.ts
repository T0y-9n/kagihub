export interface Organization {
  id: string
  name: string
  encryptedManagementKey: string
  createdAt: string
}

export interface UserAccount {
  id: string
  displayName: string
  email: string
  status: 'invited' | 'active' | 'suspended'
}

/** Short domain alias used at API boundaries. */
export type User = UserAccount

export interface Membership {
  organizationId: string
  userId: string
  role: 'member' | 'manager' | 'owner'
}

export type SpaceKind = 'shared' | 'personal'
export type SignInProvider = 'google' | 'apple' | 'microsoft' | 'github' | 'facebook' | 'line' | 'x' | 'yahoo-japan' | 'other'

/** A passwordless login through an external identity provider. The optional entry link stays inside one encrypted space. */
export interface SignInWith {
  provider: SignInProvider
  accountEntryId?: string
  accountLabel?: string
}

export type AuditKind = 'weak' | 'reused' | 'breached' | 'old' | 'site-breach' | 'two-factor' | 'expiry' | 'duplicate' | 'http' | 'similar'

export interface AuditIgnore {
  kinds: AuditKind[]
  at: string
}
/**
 * Non-login item kinds keep every value in `fields` (purposes below), never in new top-level
 * members: an older app rebuilds each entry from the members it knows and would drop the rest on its
 * next save. Only `login` ever reaches the browser extension, Auto-Type or the password checks.
 */
export type EntryKind = 'group' | 'login' | 'note' | 'card' | 'identity' | 'license' | 'bank' | 'wifi' | 'server' | 'env' | 'ssh-key' | 'client-certificate' | 'passkey'
/** Purposes owned by the non-login item kinds (see features/vault/itemKinds.ts). */
export type ItemFieldPurpose =
  | 'note-body'
  | 'card-holder' | 'card-number' | 'card-expiry' | 'card-cvc' | 'card-pin'
  | 'id-type' | 'id-name' | 'id-number' | 'id-issued' | 'id-expiry' | 'id-issuer'
  | 'license-product' | 'license-key' | 'license-registered-name' | 'license-purchased' | 'license-expiry'
  | 'bank-name' | 'bank-branch' | 'bank-account-type' | 'bank-account-number' | 'bank-pin'
  | 'wifi-ssid' | 'wifi-security' | 'wifi-password' | 'wifi-hidden'
  | 'server-type' | 'server-host' | 'server-port' | 'server-database' | 'server-username' | 'server-password'
  | 'expiry-notice-days'
  /** The environment-variable kind; `env-registration` records where it was registered with the OS (JSON). */
  | 'env-name' | 'env-value' | 'env-target' | 'env-registration'
  | 'ssh-private-key' | 'ssh-public-key' | 'ssh-fingerprint' | 'ssh-key-type' | 'ssh-signing-capability'
  | 'certificate-password' | 'certificate-subject' | 'certificate-issuer' | 'certificate-expiry' | 'certificate-fingerprint'
  | 'passkey-rp-id' | 'passkey-username' | 'passkey-user-handle' | 'passkey-credential-id' | 'passkey-private-key' | 'passkey-sign-count'
export type FieldPurpose =
  | 'username'
  | 'password'
  | 'email'
  | 'account-id'
  | 'tenant'
  | 'otp-secret'
  | 'text'
  | 'secret'
  | ItemFieldPurpose

/** Optional editor hint for a field created by a user-defined item template. */
export type TemplateFieldType = 'text' | 'secret' | 'url' | 'date' | 'number' | 'note'

export type UrlMatchMode = 'exact' | 'host' | 'subdomain' | 'path-prefix'

export interface CredentialField {
  id: string
  label: string
  purpose: FieldPurpose
  value: string
  sensitive: boolean
  autofill: boolean
  /** Missing on ordinary fields and vaults written before user-defined templates. */
  templateFieldId?: string
  /** Missing on ordinary fields; older apps still keep the regular text/secret field. */
  templateFieldType?: TemplateFieldType
}

export interface UrlRule {
  id: string
  url: string
  mode: UrlMatchMode
  androidPackage?: string
  androidCertSha256?: string[]
  iosServiceIdentifier?: string
}

export type AutoTypeFieldPurpose = 'username' | 'password' | 'totp'

/**
 * A secret-free, provider-independent Auto-Type declaration. Browser rules
 * reference a URL rule, desktop rules carry a window-title pattern, and one
 * declaration may serve both. Secret values are never stored in this object.
 */
export interface AutoTypeRule {
  id: string
  urlRuleId?: string
  /** Desktop window title pattern. `*` matches any run of characters, case-insensitively. */
  windowTitle?: string
  sequence: string
  enabled: boolean
}

/** Explicitly public search terms, stored only inside the encrypted entry. */
export interface EntrySearchTerms {
  searchAliases?: string[]
  searchPurpose?: string
}

/** Folder template identity and optional link to a second folder in the same encrypted vault. */
export interface CategoryPlacement {
  categoryKey?: string
  referenceCategoryId?: string
}

/** Encrypted in the personal vault. The extension and search projections omit this member. */
export interface SiteRotation {
  id: string
  origin: string
  fieldId: string
  purpose: 'username' | 'password'
  previous: string
  next: string
  loginFilled?: boolean
  /** The site's change page was opened for this pending change (the person may confirm it themselves). */
  pageOpened?: boolean
}

/**
 * A file attached to an item: the reference only. The bytes live once per space in the encrypted
 * document's `settings.attachmentBlobs`, looked up by `sha256`. Kept out of `fields` on purpose: field
 * labels and non-hidden values feed the extension's search hints and app handoff hints, and the file
 * name must never leave the vault. Paths that build from known members leave this out by absence.
 */
export interface EntryAttachment {
  id: string
  name: string
  /** Media type as the browser reported it (`application/octet-stream` when unknown). */
  type: string
  size: number
  /** Lower-case hex SHA-256 of the bytes; also the id of the stored content. */
  sha256: string
  addedAt: string
}

export interface BrowserFillPreference {
  mode: 'normal' | 'never' | 'exactHost'
}

export interface VaultEntry extends EntrySearchTerms, CategoryPlacement {
  /** Missing on vaults saved before item archiving was introduced. */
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
  /** One-way links to items in this encrypted document. Missing means no related items. */
  relatedIds?: string[]
  /** Missing on vaults saved before external sign-in methods were recorded. */
  signInWith?: SignInWith
  /** Missing on vaults saved before per-item browser treatment was introduced. */
  browserFill?: BrowserFillPreference
  attachments?: EntryAttachment[]
  /** The template this item started from. Removing the template never removes the item. */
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
  /** Optional ISO 8601 calendar date. Missing on older vault entries. */
  expiresAt?: string
  description?: string
  environment?: 'local' | 'lan' | 'cloud' | 'customer' | 'other'
  ownerLabel?: string
  urls: UrlRule[]
  /**
   * Identity-provider origins (for example `https://accounts.google.com`) that a
   * multi-stage or OAuth login for this entry may pass through. Auto-Type may
   * continue only inside the rule origin plus these origins.
   */
  idpOrigins?: string[]
  fields: CredentialField[]
  autoTypeRules?: AutoTypeRule[]
  tags: string[]
  favorite: boolean
  createdAt: string
  updatedAt: string
  /** Latest confirmed use, distinct from editorial changes. */
  lastUsedAt?: string
  updatedByDeviceId: string
  revision: number
}

export interface Tombstone {
  entryId: string
  deletedAt: string
  deletedByDeviceId: string
  baseRevision: number
}

export interface ChangeEvent {
  id: string
  entryId: string
  type: 'create' | 'update' | 'move' | 'delete' | 'restore'
  at: string
  deviceId: string
  deviceName: string
}

/** An older encrypted item version. Ephemeral use and rotation state is excluded. */
export interface VaultEntryVersion {
  id: string
  entryId: string
  revision: number
  updatedAt: string
  updatedByDeviceId: string
  snapshot: Omit<VaultEntry, 'lastUsedAt' | 'siteRotation'>
}

/** Last encrypted content of an item deleted within the recovery window. */
export interface DeletedVaultEntry {
  entryId: string
  rootEntryId: string
  deletedAt: string
  originalPath: string
  snapshot: VaultEntry
}

export const MAX_ENTRY_HISTORY_PER_ITEM = 20

export interface GeneratedPasswordHistoryItem {
  id: string
  value: string
  generatedAt: string
  entryTitle?: string
  entryUrl?: string
}

export interface VaultSettings {
  /** Generated values are private to the current user and stay inside the encrypted personal document. */
  generatedPasswordHistory?: GeneratedPasswordHistoryItem[]
  /** Existing optional setting, named here to preserve structural compatibility with its reader. */
  useOnlyShares?: unknown
  [key: string]: unknown
}

export interface VaultDocument {
  schemaVersion: 1
  vaultId: string
  spaceId: string
  name: string
  createdAt: string
  updatedAt: string
  entries: VaultEntry[]
  tombstones: Tombstone[]
  changes: ChangeEvent[]
  /** Older versions stay inside the encrypted document; missing means a legacy document. */
  entryVersions?: VaultEntryVersion[]
  /** Recoverable deleted content; missing means a document written before the trash feature. */
  deletedEntries?: DeletedVaultEntry[]
  settings: VaultSettings
  /** Credential evidence for a personal Space whose user wrap was removed by a key rotation. */
  staffRecovery?: PersonalRecoveryCredential
}

export interface PersonalRecoveryCredential {
  userWrap: WrappedSpaceKey & { kdf: KdfParameters }
  secret: string
}

export interface KdfParameters {
  name: 'argon2id'
  salt: string
  userKekSalt: string
  memoryKiB: number
  iterations: number
  parallelism: number
}

export interface WrappedSpaceKey {
  recipientType: 'user' | 'organization-management'
  recipientId: string
  algorithm: 'AES-GCM'
  iv: string
  ciphertext: string
  /** User-specific KDF metadata. Missing on wrappers written before unlock-key rotation. */
  kdf?: KdfParameters
  /** Monotonic per-recipient wrapper generation. Missing means generation zero. */
  generation?: number
  /** HMAC under a key derived from the wrapped DEK; required on every rewrap (generation 1 or later). */
  rewrapTag?: string
  /** Authentication of this user wrap with the recipient’s personal Space DEK. */
  recipientProof?: string
}

export interface VaultEnvelope {
  format: 'key-vault-envelope'
  formatVersion: 1 | 2
  vaultId: string
  spaceId: string
  kdf: KdfParameters
  wrappedKeys: WrappedSpaceKey[]
  payload: {
    algorithm: 'AES-GCM'
    iv: string
    ciphertext: string
  }
  payloadHash: string
  /** Present on a v2 envelope when written to the synchronization server. */
  syncRevision?: { revision: number, mac: string }
}

export interface VaultSpace {
  id: string
  organizationId: string
  kind: SpaceKind
  name: string
  ownerUserId: string | null
  encryptedDocument: VaultEnvelope
  wrappedKeys: WrappedSpaceKey[]
  revision: number
}

/** Short domain alias used at API boundaries. */
export type Space = VaultSpace

export interface KeyFileV1 {
  format: 'key-vault-key-file'
  version: 1
  keyId: string
  keyData: string
  checksum: string
  createdAt: string
}
