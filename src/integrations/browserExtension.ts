import { isTauri } from '@tauri-apps/api/core'
import { displayPath, entryField, type VaultEntry } from '../features/vault/types'
import { normalizeSignInWith, signInAccountDisplay } from '../features/vault/signInWith'
import { resolveUsableEntryReferences, type FieldReferenceOptions } from '../features/vault/fieldReferences'
import { EMPTY_APP_ACCESS, grantsForExtension, parseDeliveryLog, parseGrantProposal, type AppAccessState, type AppDeliveryLog, type AppGrantProposal } from '../features/appGrants/appGrants'
import { equivalentHostsForUrlRules, normalizeIdpOrigins, normalizeTotpInput, type EquivalentDomainGroups, otpTypeFromField, parseAutoTypeSequence, projectSearchMetadata, validateAutoTypeRules, type AutoTypeRule, type VaultEntry as CoreVaultEntry, type UrlRule } from '../core'

import type { SiteRotation } from '../core/types'
import { validateCredential, validateFillItem } from '../../extension/security.js'
import { t } from '../i18n/translate.ts'

const STORAGE_KEY = 'key-vault-extension-id'
const EXTENSION_ID = /^[a-p]{32}$/

/**
 * The ID Chrome and Edge give the Key Vault extension: the manifest carries a fixed "key", so the
 * extension the setup installs (and any copy loaded unpacked) always gets this ID. It is only a
 * starting value for the connect dialog; a saved ID still decides whether an extension is in use.
 */
export const SHIPPED_EXTENSION_ID = 'ldpehloghmdpjckjofcmliembdjnhmkb'

interface ChromeRuntime {
  sendMessage(extensionId: string, message: unknown, callback: (response: unknown) => void): void
  lastError?: { message?: string }
}

function runtime(): ChromeRuntime | undefined {
  return (globalThis as typeof globalThis & { chrome?: { runtime?: ChromeRuntime } }).chrome?.runtime
}

/**
 * True only in a Chromium page that can message an extension. The desktop window (WebView2) has no
 * chrome.runtime for extensions, so an id saved there could never be reached (CR-BUG-0180).
 */
export function canReachBrowserExtension(): boolean {
  return !isTauri() && typeof runtime()?.sendMessage === 'function'
}

/**
 * Unlocking hands credentials to this extension, so a page anyone can open must not be talked into naming
 * another one. Only a page served from this machine, as in development and tests, may use a different id.
 */
export function acceptsExtensionId(id: string, pageHostname: string | undefined): boolean {
  return id === SHIPPED_EXTENSION_ID ||
    pageHostname === 'localhost' || pageHostname === '127.0.0.1' || pageHostname === '[::1]'
}

// Every caller treats "no id" as "no extension", so returning '' where none can be reached stops the
// unlock sync and the 10-minute sync from failing and announcing a disconnect that is not one.
export function getBrowserExtensionId(): string {
  if (!canReachBrowserExtension()) return ''
  const saved = localStorage.getItem(STORAGE_KEY) ?? ''
  return acceptsExtensionId(saved, globalThis.location?.hostname) ? saved : ''
}

export function saveBrowserExtensionId(value: string): string {
  const normalized = value.trim().toLowerCase()
  if (!EXTENSION_ID.test(normalized)) throw new Error(t('拡張機能IDは32文字で入力してください。'))
  if (!acceptsExtensionId(normalized, globalThis.location?.hostname)) {
    throw new Error(t('鍵ハブの拡張以外には接続できません。'))
  }
  localStorage.setItem(STORAGE_KEY, normalized)
  return normalized
}

// Equivalent domain groups of the open vault (equivalentDomains.ts). The app sets them after unlocking and
// whenever the setting changes, and empties them on lock, like the clipboard clear delay.
let extensionEquivalentDomains: EquivalentDomainGroups = []

export function setExtensionEquivalentDomains(groups: EquivalentDomainGroups): void {
  extensionEquivalentDomains = groups.map(group => [...group])
}

// The extension refuses the complete session over one item it does not accept (extension/security.js). Display text
// (title, folder path) is cut to its limits; anything else it would refuse is held back by running its own check here,
// so a rule the vault does not mirror can never reject the session again.
const EXTENSION_TITLE_MAX = 200
const EXTENSION_PATH_MAX = 1000

export function buildExtensionCredentials(entries: VaultEntry[], canUseReference?: FieldReferenceOptions['canUse'], equivalentDomains: EquivalentDomainGroups = extensionEquivalentDomains) {
  const resolvedEntries = resolveUsableEntryReferences(entries, { canUse: canUseReference })
  return resolvedEntries.filter((entry) => !entry.archived && entry.kind === 'login' && entry.browserFill?.mode !== 'never' && (entry.url !== '' || entryField(entry, 'password') !== '')).map((entry) => {
    const inSpace = resolvedEntries.filter((item) => item.space === entry.space)
    const retainedRules = entry.urlRules?.map((rule, index) => index === 0 && entry.url ? { ...rule, url: entry.url } : { ...rule }) ?? []
    const urls: UrlRule[] = retainedRules.length > 0
      ? retainedRules
      : entry.url ? [{ id: `primary-${entry.id}`, url: entry.url, mode: 'exact' }] : []
    const coreEntry: CoreVaultEntry = {
      id: entry.id, parentId: entry.parentId, kind: entry.kind, title: entry.title,
      description: entry.description || undefined, environment: entry.environment,
      ownerLabel: entry.ownerLabel || undefined, urls,
      ...(entry.idpOrigins ? { idpOrigins: [...entry.idpOrigins] } : {}),
      fields: entry.fields.map((field) => ({ ...field })),
      ...(entry.autoTypeRules ? { autoTypeRules: entry.autoTypeRules.filter((rule) => rule.urlRuleId !== undefined).map((rule) => ({ ...rule })) } : {}),
      tags: [...entry.tags], favorite: entry.favorite, createdAt: entry.updatedAt, updatedAt: entry.updatedAt,
      updatedByDeviceId: 'pwa-extension-session', revision: 1,
    }
    let autoTypeRules: Array<{ id: string; urlRuleId: string; sequence: string; enabled: boolean; scopeUrl: string; scopeMode: 'exact' | 'path-prefix' }> = []
    let idpOrigins: string[] = []
    try { idpOrigins = normalizeIdpOrigins(entry.idpOrigins) } catch { idpOrigins = [] }
    let totp = ''
    const otpValue = entryField(entry, 'otp-secret')
    try { totp = otpTypeFromField(otpValue) === 'totp' ? normalizeTotpInput(otpValue) : '' } catch { totp = '' }
    try {
      autoTypeRules = validateAutoTypeRules(coreEntry).flatMap(({ rule, urlRule, normalizedScopeUrl }) =>
        rule.urlRuleId && urlRule && normalizedScopeUrl ? [{
          id: rule.id, urlRuleId: rule.urlRuleId, sequence: rule.sequence, enabled: rule.enabled,
          scopeUrl: normalizedScopeUrl, scopeMode: urlRule.mode as 'exact' | 'path-prefix',
        }] : [])
    } catch {
      // Invalid or legacy declarations never cross the extension trust boundary.
    }
    const path = `${entry.space === 'shared' ? /* i18n-data */ '共有' : /* i18n-data */ '個人'} / ${displayPath(inSpace, entry.id)}`
    const signInMethod = normalizeSignInWith(entry.signInWith)
    const accountDisplay = signInMethod ? signInAccountDisplay(entry, entries) : undefined
    const signInWith = signInMethod ? normalizeSignInWith({
      provider: signInMethod.provider,
      ...(accountDisplay && accountDisplay.state !== 'unspecified' ? { accountLabel: accountDisplay.label } : {}),
    }) : undefined
    const hintValues: string[] = [entry.title, path, ...entry.tags]
    for (const value of [entry.url, ...urls.map((rule) => rule.url)]) {
      if (!value) continue
      try {
        const parsed = new URL(value)
        if (parsed.username || parsed.password) continue
        hintValues.push(`${parsed.origin}${parsed.pathname}`, parsed.origin, parsed.hostname)
      } catch { /* Invalid URLs are already excluded from autofill rules. */ }
    }
    for (const field of signInWith ? [] : entry.fields) {
      if (!field.sensitive && !['password', 'otp-secret', 'secret'].includes(field.purpose) && field.value) hintValues.push(field.value)
    }
    const pathSegments = path.normalize('NFKC').trim().toLowerCase().split(/\s*(?:\/|\\|>|›|»)\s*/u).filter(Boolean)
    const searchHints = Array.from(new Set([...hintValues, ...pathSegments].flatMap((value) => {
      const normalized = value.normalize('NFKC').trim().toLowerCase()
      if (!normalized) return []
      return normalized.length <= 512 ? [normalized] : []
    }))).slice(0, 64)
    // Fields the person marked "Fill on the site" beyond ID/password/mail/TOTP (PIN, confirmation number,
    // ...). The extension matches them to page inputs by heading and sends a page only one value (or one
    // requested digit) at a time.
    const extraFields = (signInWith ? [] : entry.fields)
      .filter((field) => field.autofill && !['username', 'password', 'email', 'otp-secret'].includes(field.purpose) && field.label.trim() !== '' && field.value !== '')
      .slice(0, 20)
      .map((field) => ({ label: field.label.slice(0, 100), value: field.value.slice(0, 2000) }))
    // Exact (and path-prefix) rules are never widened; only host and subdomain rules give equivalent hosts.
    const equivalentHosts = equivalentHostsForUrlRules(urls, equivalentDomains)
    return {
      id: entry.id,
      // Title and folder path are display text: cut to the extension's limit. Sign-in values are never cut.
      title: entry.title.slice(0, EXTENSION_TITLE_MAX),
      space: entry.space,
      path: path.slice(0, EXTENSION_PATH_MAX),
      username: signInWith ? '' : entryField(entry, 'username') || entryField(entry, 'email'),
      password: signInWith ? '' : entryField(entry, 'password'),
      urls: Array.from(new Set([entry.url, ...urls.map((rule) => rule.url)].filter((url) => typeof url === 'string' && url.length > 0))).slice(0, 20),
      autoTypeRules: signInWith ? [] : autoTypeRules,
      totp: signInWith ? '' : totp,
      idpOrigins: signInWith ? [] : idpOrigins,
      ...(entry.browserFill ? { browserFill: { mode: entry.browserFill.mode } } : {}),
      ...(signInWith ? { signInWith } : {}),
      ...(extraFields.length > 0 ? { extraFields } : {}),
      ...(equivalentHosts.length > 0 ? { equivalentHosts } : {}),
      searchMetadata: projectSearchMetadata({
        kind: entry.kind, title: entry.title, searchAliases: entry.searchAliases, searchPurpose: entry.searchPurpose, urls,
      }),
      searchHints,
    }
  }).filter((credential) => validateCredential(credential) !== null)
}

const IDENTITY_BROWSER_FIELD = /^(?:氏名|お名前|姓|名|苗字|名字|郵便番号|都道府県|市区町村|市町村|番地|町名|住所|建物名?|マンション|電話|携帯|メール(?:アドレス)?|会社|勤務先|組織|name|given.?name|first.?name|family.?name|last.?name|surname|postal|zip|prefecture|state|province|city|town|address|street|building|apartment|suite|tel|phone|e.?mail|organization|company)$/iu
const CARD_BROWSER_PURPOSES = new Set(['card-holder', 'card-number', 'card-expiry', 'card-cvc'])

/** Projects only the values that a payment or identity form can consume. The extension validates this again. */
export function buildExtensionFillItems(entries: VaultEntry[], canUseReference?: FieldReferenceOptions['canUse']) {
  // Card and address values may be field references too; hand the extension the resolved values only.
  const resolvedEntries = resolveUsableEntryReferences(entries, { canUse: canUseReference })
  return resolvedEntries.filter((entry) => !entry.archived && (entry.kind === 'card' || entry.kind === 'identity')).map((entry) => {
    const inSpace = resolvedEntries.filter((item) => item.space === entry.space)
    const fields = entry.fields.filter((field) => field.value !== '' && (
      entry.kind === 'card'
        ? CARD_BROWSER_PURPOSES.has(field.purpose)
        : field.purpose === 'id-name' || IDENTITY_BROWSER_FIELD.test(field.label.trim())
    )).slice(0, 30).map((field) => ({ purpose: field.purpose, label: field.label.slice(0, 100), value: field.value.slice(0, 2000) }))
    return {
      id: entry.id,
      title: entry.title.slice(0, EXTENSION_TITLE_MAX),
      space: entry.space,
      path: `${entry.space === 'shared' ? /* i18n-data */ '共有' : /* i18n-data */ '個人'} / ${displayPath(inSpace, entry.id)}`.slice(0, EXTENSION_PATH_MAX),
      kind: entry.kind,
      fields,
    }
  }).filter((item) => item.fields.length > 0 && validateFillItem(item) !== null)
}

function send(extensionId: string, message: unknown): Promise<{ ok?: boolean; error?: string }> {
  const chromeRuntime = runtime()
  if (!chromeRuntime) return Promise.reject(new Error(t('Chromium拡張との接続APIを利用できません。')))
  return new Promise((resolve, reject) => {
    chromeRuntime.sendMessage(extensionId, message, (response) => {
      if (chromeRuntime.lastError) reject(new Error(t('鍵ハブ拡張へ接続できません。')))
      else resolve((response ?? {}) as { ok?: boolean; error?: string })
    })
  })
}

/**
 * The message for a refused KV_SYNC_SESSION. Only a short code is shown (the reply comes from outside the page).
 * The vault sends only items that pass the extension's own validateCredential/validateFillItem, so INVALID_CREDENTIAL
 * means the running extension is older than this page: say how to update it instead of leaving a bare code.
 */
export function extensionSessionRefusal(error: unknown): string {
  const code = typeof error === 'string' && /^[A-Z_:]{1,64}$/.test(error) ? error : t('理由なし')
  const base = t('鍵ハブ拡張がセッションを受理しませんでした（{code}）。', { code })
  if (code !== 'INVALID_CREDENTIAL') return base
  return t('{base}拡張が古いままです。最新のインストーラーで入れ直してから、拡張の画面（chrome://extensions）で鍵ハブの「再読み込み」を押してください。', { base })
}

/**
 * §25.10.1: the grants ride with the unlocked session and die with it. Sending only the live ones means a
 * revocation takes effect at the very next sync - there is no separate "forget this" message to lose.
 */
export async function syncBrowserExtension(
  entries: VaultEntry[],
  extensionId = getBrowserExtensionId(),
  appAccess: AppAccessState = EMPTY_APP_ACCESS,
  useOnlyCatalog?: readonly unknown[],
  canUseReference?: FieldReferenceOptions['canUse'],
  /** Narrows the list just before it is sent (item re-prompt leaves out marked items not yet confirmed). */
  narrow?: (entries: VaultEntry[]) => VaultEntry[],
): Promise<void> {
  if (!extensionId) return
  const sent = narrow ? narrow(entries) : entries
  const credentials = buildExtensionCredentials(sent, canUseReference)
  const fillItems = buildExtensionFillItems(sent, canUseReference)
  const result = await send(extensionId, {
    type: 'KV_SYNC_SESSION', credentials, fillItems, appGrants: grantsForExtension(appAccess), expiresAt: Date.now() + 15 * 60 * 1000,
  })
  if (!result.ok) throw new Error(extensionSessionRefusal(result.error))
  if (useOnlyCatalog) await sendUseOnlyCatalog(useOnlyCatalog, extensionId)
}

/** §25.10.14: the fill-only rows and their sealed capsules. Replaces what the extension held; lock clears it there. */
export async function sendUseOnlyCatalog(items: readonly unknown[], extensionId = getBrowserExtensionId()): Promise<void> {
  if (!extensionId) return
  const result = await send(extensionId, { type: 'KV_USE_ONLY_CATALOG', catalog: items })
  if (!result.ok) throw new Error(t('鍵ハブ拡張が自動入力専用の項目を受理しませんでした。'))
}

export async function openUseOnlyExtensionCatalog(rows: readonly unknown[], extensionId = getBrowserExtensionId()): Promise<unknown[]> {
  if (!extensionId) return []
  const result = await send(extensionId, { type: 'KV_USE_ONLY_OPEN_CATALOG', rows }) as { ok?: boolean; rows?: unknown }
  return result.ok && Array.isArray(result.rows) ? result.rows : []
}

export async function prepareSiteRotation(entryId: string, pending: SiteRotation, mode: 'change' | 'login'): Promise<string> {
  const result = await send(getBrowserExtensionId(), { type: 'KV_SITE_ROTATION_PREPARE', entryId,
    rotationId: pending.id, origin: pending.origin, purpose: pending.purpose, mode }) as { ok?: boolean; ticket?: unknown }
  if (!result.ok || typeof result.ticket !== 'string') throw new Error(t('対象サイトのタブを1枚にし、拡張のサイト権限と接続を確認してください。'))
  return result.ticket
}

export async function deliverSiteRotation(entryId: string, pending: SiteRotation, mode: 'change' | 'login', ticket: string): Promise<void> {
  const result = await send(getBrowserExtensionId(), { type: 'KV_SITE_ROTATION_FILL', entryId, rotationId: pending.id,
    origin: pending.origin, purpose: pending.purpose, mode, ticket, next: pending.next, previous: pending.previous })
  if (!result.ok) throw new Error(t('入力できませんでした。対象の空欄を表示して、もう一度フォームを確認してください。'))
}

export async function requestUseOnlyFill(entryRef: string, origin: string, extensionId = getBrowserExtensionId()): Promise<{ ok?: boolean; error?: string }> {
  if (!extensionId) return { ok: false, error: 'HOST_UNAVAILABLE' }
  return send(extensionId, { type: 'KV_USE_ONLY_FILL', entry_ref: entryRef, top_frame_origin: origin })
}

export async function requestFillKeyPublic(extensionId = getBrowserExtensionId()): Promise<{
  device_fill_key_id: string
  public_key_base64url: string
} | null> {
  if (!extensionId) return null
  try {
    const result = await send(extensionId, { type: 'KV_USE_ONLY_FILL_KEY_PUBLIC' }) as {
      ok?: boolean
      device_fill_key_id?: string
      public_key_base64url?: string
    }
    if (result.ok !== true || typeof result.device_fill_key_id !== 'string' || typeof result.public_key_base64url !== 'string') {
      return null
    }
    return { device_fill_key_id: result.device_fill_key_id, public_key_base64url: result.public_key_base64url }
  } catch {
    return null
  }
}

/**
 * The web vault reads the My Number card through the extension, its native host and key-vault-desktop.exe
 * (KV_MY_NUMBER_CARD in background.js). The answer carries the certificate and, for a signature, the signature only.
 */
export async function requestMyNumberCard(
  request: { op: 'certificate' } | { op: 'sign'; message: string; pin: string },
  extensionId = getBrowserExtensionId(),
): Promise<{ ok: true; certificate: string; signature?: string } | { ok: false; error: string }> {
  if (!extensionId) return { ok: false, error: 'UNSUPPORTED' }
  let result: { ok?: boolean; error?: string; certificate?: unknown; signature?: unknown }
  try { result = await send(extensionId, { type: 'KV_MY_NUMBER_CARD', ...request }) }
  catch { return { ok: false, error: 'UNSUPPORTED' } }
  if (result.ok === true && typeof result.certificate === 'string') {
    return typeof result.signature === 'string' ? { ok: true, certificate: result.certificate, signature: result.signature } : { ok: true, certificate: result.certificate }
  }
  return { ok: false, error: typeof result.error === 'string' ? result.error : 'CARD_ERROR' }
}

export async function requestMyNumberCardDevice(request: object): Promise<unknown> {
  const extensionId = getBrowserExtensionId()
  if (!extensionId) return null
  return await send(extensionId, { type: 'KV_MY_NUMBER_CARD_DEVICE', request })
}

/**
 * §25.10: pulls (and clears) what the extension staged - the grant proposals a human ticked in the popup
 * and the delivery log. Neither carries a secret value; the vault is the only place they can be persisted.
 */
export async function pullAppGrantRecords(extensionId = getBrowserExtensionId()): Promise<{ proposals: AppGrantProposal[]; logs: AppDeliveryLog[] }> {
  if (!extensionId) return { proposals: [], logs: [] }
  const result = await send(extensionId, { type: 'KV_APP_GRANT_RECORDS' }) as { ok?: boolean; proposals?: unknown; logs?: unknown }
  if (!result.ok || !Array.isArray(result.proposals) || !Array.isArray(result.logs)) throw new Error(t('拡張の受け渡し記録を読み出せませんでした。'))
  return {
    proposals: (Array.isArray(result.proposals) ? result.proposals : []).map(parseGrantProposal).filter((item): item is AppGrantProposal => item !== null),
    logs: (Array.isArray(result.logs) ? result.logs : []).map(parseDeliveryLog).filter((item): item is AppDeliveryLog => item !== null),
  }
}

/**
 * §25.10.10: a local application paired with the broker.
 *
 * This is not vault data. Whether a token is alive is state the broker holds, and it must not travel to other
 * devices: an approval here says nothing about another executable running on another machine. So unlike a grant
 * it is not kept in the VaultDocument; the broker's register is read through the extension. It holds no secret.
 */
export interface PairedApp {
  appId: string
  displayName: string
  binaryPath: string
  binarySha256: string
  shortHash: string
  pairedAt: number
  revokedAt: number | null
  /** False when the broker could not write its register to disk, so the person learns that a restart needs a new approval. */
  persisted: boolean
}

/**
 * Narrows one record from the broker to what may be shown. A record without the executable's path and hash is
 * dropped, because the person could not tell what they are revoking.
 */
export function parsePairedApp(value: unknown): PairedApp | null {
  if (!value || typeof value !== 'object') return null
  const item = value as Record<string, unknown>
  if (typeof item.appId !== 'string' || !/^[a-z0-9][a-z0-9-]{0,63}$/u.test(item.appId)) return null
  if (typeof item.displayName !== 'string' || item.displayName.length === 0 || item.displayName.length > 80) return null
  if (typeof item.binaryPath !== 'string' || item.binaryPath.length === 0 || item.binaryPath.length > 1024) return null
  if (typeof item.binarySha256 !== 'string' || !/^[a-f0-9]{64}$/u.test(item.binarySha256)) return null
  if (typeof item.pairedAt !== 'number' || !Number.isFinite(item.pairedAt)) return null
  return {
    appId: item.appId, displayName: item.displayName, binaryPath: item.binaryPath, binarySha256: item.binarySha256,
    shortHash: typeof item.shortHash === 'string' ? item.shortHash : item.binarySha256.slice(0, 8),
    pairedAt: item.pairedAt,
    revokedAt: typeof item.revokedAt === 'number' ? item.revokedAt : null,
    persisted: item.persisted !== false,
  }
}

export async function pullPairedApps(extensionId = getBrowserExtensionId()): Promise<PairedApp[]> {
  if (!extensionId) return []
  try {
    const result = await send(extensionId, { type: 'KV_APP_PAIRED_LIST' }) as { ok?: boolean; apps?: unknown }
    if (!result.ok) return []
    return (Array.isArray(result.apps) ? result.apps : []).map(parsePairedApp).filter((item): item is PairedApp => item !== null)
  } catch {
    // Without an extension or a broker, the same screen as "nothing connected yet" is right.
    return []
  }
}

/** Revokes an application. The broker moves the epoch on, so every token it holds stops matching at once. */
export async function revokePairedApp(appId: string, extensionId = getBrowserExtensionId()): Promise<boolean> {
  if (!extensionId) return false
  try {
    const result = await send(extensionId, { type: 'KV_APP_PAIRED_REVOKE', appId }) as { ok?: boolean }
    return result.ok === true
  } catch {
    return false
  }
}

export async function lockBrowserExtension(extensionId = getBrowserExtensionId()): Promise<void> {
  if (!extensionId) return
  const response = await send(extensionId, { type: 'KV_LOCK' })
  if (response.ok !== true) throw new Error(t('鍵ハブ拡張の施錠を確認できませんでした。'))
}

/** An Auto-Type rule the extension recorded from a real login (structure only) and the human saved in its popup. */
export interface RecordedMacroProposal {
  proposalId: string
  /** Entry chosen in the popup, or null for "save as a new entry" (credentials to be typed in by the human later). */
  entryId: string | null
  title: string
  scopeUrl: string
  scopeMode: 'exact' | 'path-prefix'
  sequence: string
  idpOrigins: string[]
  recordedAt: number
}

const PROPOSAL_ID = /^[A-Za-z0-9-]{1,64}$/

function parseProposal(value: unknown): RecordedMacroProposal | null {
  if (!value || typeof value !== 'object') return null
  const candidate = value as Record<string, unknown>
  if (typeof candidate.proposalId !== 'string' || !PROPOSAL_ID.test(candidate.proposalId)) return null
  if (candidate.entryId !== null && typeof candidate.entryId !== 'string') return null
  if (typeof candidate.title !== 'string' || typeof candidate.scopeUrl !== 'string' || typeof candidate.sequence !== 'string') return null
  if (candidate.scopeMode !== 'exact' && candidate.scopeMode !== 'path-prefix') return null
  let scopeUrl: string
  try {
    const parsed = new URL(candidate.scopeUrl)
    if (parsed.protocol !== 'https:' || parsed.search || parsed.hash || parsed.username || parsed.password) return null
    scopeUrl = parsed.toString()
  } catch { return null }
  try { parseAutoTypeSequence(candidate.sequence) } catch { return null }
  let idpOrigins: string[]
  try { idpOrigins = normalizeIdpOrigins(candidate.idpOrigins ?? []) } catch { return null }
  return {
    proposalId: candidate.proposalId, entryId: candidate.entryId as string | null, title: candidate.title.slice(0, 200),
    scopeUrl, scopeMode: candidate.scopeMode, sequence: candidate.sequence, idpOrigins,
    recordedAt: typeof candidate.recordedAt === 'number' ? candidate.recordedAt : Date.now(),
  }
}

/** Reads the popup proposals. A later receipt releases only items the vault persisted. */
export async function pullRecordedMacros(extensionId = getBrowserExtensionId()): Promise<RecordedMacroProposal[]> {
  if (!extensionId) return []
  const result = await send(extensionId, { type: 'KV_MACRO_PROPOSALS' }) as { ok?: boolean; proposals?: unknown }
  if (!result.ok || !Array.isArray(result.proposals)) throw new Error(t('拡張の入力ルールを読み出せませんでした。'))
  return result.proposals.map(parseProposal).filter((item): item is RecordedMacroProposal => item !== null)
}

// ---- Mailbox password rotation (contract §8) ----
// The extension generates the new value and hands it to Mail-Thunder, but only this app can write the
// encrypted vault. So it stages the value here as a *pending* field next to the still-valid password, and
// promotes or discards it when Mail-Thunder's report comes back through the broker.

export interface RotationRecord {
  handoffId: string
  credentialId: string
  credentialPath: string
  /** The vault the item was chosen from. A personal and a shared item can share an id. Absent on older records. */
  targetSpace?: VaultEntry['space'] | null
  /** Present only while the extension still holds the value in memory; null once this vault has it. */
  newPassword: string | null
  stagedAt: number
  outcome: 'promote' | 'rollback' | null
}

const HANDOFF_ID = /^[A-Za-z0-9_-]{43}$/

export function pendingPasswordFieldId(handoffId: string): string {
  return `rotation-pending-${handoffId.slice(0, 12)}`
}

function parseRotationRecord(value: unknown): RotationRecord | null {
  if (!value || typeof value !== 'object') return null
  const candidate = value as Record<string, unknown>
  if (typeof candidate.handoffId !== 'string' || !HANDOFF_ID.test(candidate.handoffId)) return null
  if (typeof candidate.credentialId !== 'string' || candidate.credentialId.length === 0) return null
  if (candidate.newPassword !== null && typeof candidate.newPassword !== 'string') return null
  if (candidate.outcome !== null && candidate.outcome !== 'promote' && candidate.outcome !== 'rollback') return null
  const targetSpace = candidate.targetSpace ?? null
  if (targetSpace !== null && targetSpace !== 'personal' && targetSpace !== 'shared') return null
  return {
    handoffId: candidate.handoffId, credentialId: candidate.credentialId, targetSpace,
    credentialPath: typeof candidate.credentialPath === 'string' ? candidate.credentialPath.slice(0, 1000) : '',
    newPassword: candidate.newPassword as string | null,
    stagedAt: typeof candidate.stagedAt === 'number' ? candidate.stagedAt : Date.now(),
    outcome: candidate.outcome as RotationRecord['outcome'],
  }
}

export async function pullRotationRecords(extensionId = getBrowserExtensionId()): Promise<RotationRecord[]> {
  if (!extensionId) return []
  const result = await send(extensionId, { type: 'KV_ROTATION_RECORDS', receiptVersion: 1 }) as { ok?: boolean; records?: unknown }
  if (!result.ok || !Array.isArray(result.records)) throw new Error(t('拡張のパスワード更新記録を読み出せませんでした。'))
  return result.records.map(parseRotationRecord).filter((item): item is RotationRecord => item !== null)
}

/** One fill or Auto-Type start reported by the extension: the item id and when. No secret. */
export interface FillUse { id: string; at: string }

export function parseFillUses(reply: unknown): FillUse[] {
  const uses = (reply as { ok?: unknown; uses?: unknown } | null)?.ok === true ? (reply as { uses?: unknown }).uses : null
  if (!Array.isArray(uses)) return []
  return uses.flatMap((item: unknown) => {
    const { id, at } = (typeof item === 'object' && item !== null ? item : {}) as { id?: unknown; at?: unknown }
    return typeof id === 'string' && id !== '' && typeof at === 'string' && Number.isFinite(Date.parse(at)) ? [{ id, at }] : []
  })
}

/** Takes the uses the extension recorded since the last call (the extension forgets them). Never throws. */
export async function pullFillUses(extensionId = getBrowserExtensionId()): Promise<FillUse[]> {
  if (!extensionId) return []
  try { return parseFillUses(await send(extensionId, { type: 'KV_FILL_USES' })) } catch { return [] }
}

/**
 * How many local-app requests are waiting for a human answer, or 0 when the extension is not
 * installed, not connected, or cannot be reached. Never throws: a failed count must not be able
 * to keep the vault open.
 */
export async function handoffWaitingCount(extensionId = getBrowserExtensionId()): Promise<number> {
  if (!extensionId) return 0
  try {
    const reply = await send(extensionId, { type: 'KV_HANDOFF_WAITING' })
    const count = (reply as { ok?: boolean, count?: unknown } | null)?.count
    return typeof count === 'number' && Number.isFinite(count) && count > 0 ? count : 0
  } catch {
    return 0
  }
}

export interface ExtensionQueueReceipt {
  macros: string[]
  proposals: string[]
  logs: string[]
  rotations: Pick<RotationRecord, 'handoffId' | 'outcome'>[]
}

export async function acknowledgeExtensionQueue(extensionId: string, receipt: ExtensionQueueReceipt): Promise<void> {
  const requests = []
  if (receipt.macros.length) requests.push({ type: 'KV_MACRO_ACK', proposalIds: receipt.macros })
  if (receipt.proposals.length || receipt.logs.length) requests.push({ type: 'KV_APP_GRANT_ACK', proposalIds: receipt.proposals, logIds: receipt.logs })
  if (receipt.rotations.length) requests.push({ type: 'KV_ROTATION_ACK', records: receipt.rotations })
  for (const request of requests) {
    if (!(await send(extensionId, request)).ok) throw new Error(t('拡張に保存済み記録の受領を通知できませんでした。'))
  }
}

function withPasswordValue(entry: VaultEntry, value: string): VaultEntry {
  const existing = entry.fields.find((field) => field.purpose === 'password')
  const fields = existing
    ? entry.fields.map((field) => field.purpose === 'password' ? { ...field, value } : { ...field })
    : [...entry.fields.map((field) => ({ ...field })), { id: `${entry.id}-password`, label: /* i18n-data */ 'パスワード', purpose: 'password' as const, value, sensitive: true, autofill: true }]
  return { ...entry, fields }
}

function withoutPendingField(entry: VaultEntry, fieldId: string): VaultEntry {
  return { ...entry, fields: entry.fields.filter((field) => field.id !== fieldId).map((field) => ({ ...field })) }
}

/**
 * Applies the extension's rotation records to the vault.
 * - staged (a value, no outcome)  -> keep the current password, add the pending field
 * - promote                       -> the pending value becomes the password, the old one is gone
 * - rollback                      -> the pending field is dropped, the old password stays
 * A record with no value and no outcome is already staged here and is left for the next round: it is not
 * acknowledged, so the extension keeps tracking it until Mail-Thunder reports.
 */
export function applyRotationRecords(entries: VaultEntry[], records: RotationRecord[], options: { now?: string } = {}): {
  entries: VaultEntry[]; acknowledge: string[]; staged: RotationRecord[]; promoted: RotationRecord[]; rolledBack: RotationRecord[]; rejected: RotationRecord[]
} {
  const now = options.now ?? new Date().toISOString()
  let next = entries
  const acknowledge: string[] = []
  const staged: RotationRecord[] = []
  const promoted: RotationRecord[] = []
  const rolledBack: RotationRecord[] = []
  const rejected: RotationRecord[] = []
  for (const record of records) {
    if (!record.outcome && !record.newPassword) continue
    // Only the item in the chosen space. An older record without a space that matches two items is not guessed.
    const matching = next.filter((item) => item.id === record.credentialId && item.kind === 'login' &&
      (!record.targetSpace || item.space === record.targetSpace))
    const entry = matching.length === 1 ? matching[0]! : undefined
    if (!entry) { rejected.push(record); continue }
    const fieldId = pendingPasswordFieldId(record.handoffId)
    const pending = entry.fields.find((field) => field.id === fieldId)
    let updated: VaultEntry
    if (record.outcome === 'promote') {
      const value = record.newPassword ?? pending?.value ?? ''
      if (!value) { rejected.push(record); continue }
      updated = withoutPendingField(withPasswordValue(entry, value), fieldId)
      promoted.push(record)
    } else if (record.outcome === 'rollback') {
      updated = withoutPendingField(entry, fieldId)
      rolledBack.push(record)
    } else {
      const field = { id: fieldId, label: /* i18n-data */ 'パスワード更新の保留値', purpose: 'secret' as const, value: record.newPassword ?? '', sensitive: true, autofill: false }
      updated = { ...entry, fields: [...entry.fields.filter((item) => item.id !== fieldId).map((item) => ({ ...item })), field] }
      staged.push(record)
    }
    next = next.map((item) => item === entry ? { ...updated, updatedAt: now } : item)
    acknowledge.push(record.handoffId)
  }
  return { entries: next, acknowledge, staged, promoted, rolledBack, rejected }
}

function urlRulesWithScope(entry: VaultEntry, proposal: RecordedMacroProposal): { urlRules: UrlRule[]; urlRuleId: string } {
  // buildExtensionCredentials rewrites the first retained rule's URL to entry.url, so the primary rule always comes first.
  const urlRules: UrlRule[] = entry.urlRules && entry.urlRules.length > 0
    ? entry.urlRules.map((rule) => ({ ...rule }))
    : [{ id: `primary-${entry.id}`, url: entry.url, mode: 'exact' }]
  const sameUrl = (url: string) => { try { return new URL(url).toString() === proposal.scopeUrl } catch { return false } }
  const existing = urlRules.find((rule, index) => sameUrl(index === 0 ? entry.url : rule.url))
  if (existing) return { urlRules, urlRuleId: existing.id }
  const added: UrlRule = { id: `rec-url-${proposal.proposalId.slice(0, 12)}`, url: proposal.scopeUrl, mode: proposal.scopeMode }
  return { urlRules: [...urlRules, added], urlRuleId: added.id }
}

function applyProposalToEntry(entry: VaultEntry, proposal: RecordedMacroProposal, now: string): VaultEntry | null {
  const { urlRules, urlRuleId } = urlRulesWithScope(entry, proposal)
  const rule: AutoTypeRule = { id: `rec-${proposal.proposalId.slice(0, 12)}`, urlRuleId, sequence: proposal.sequence, enabled: true }
  const autoTypeRules = [...(entry.autoTypeRules ?? []).filter((item) => item.urlRuleId !== urlRuleId), rule]
  const idpOrigins = normalizeIdpOrigins([...(entry.idpOrigins ?? []), ...proposal.idpOrigins])
  const fields = entry.fields.map((field) => ({ ...field }))
  const needsTotp = proposal.sequence.includes('{TOTP}') && !fields.some((field) => field.purpose === 'otp-secret' && field.autofill)
  if (needsTotp) fields.push({ id: `otp-${proposal.proposalId.slice(0, 12)}`, label: /* i18n-data */ 'ワンタイムコード', purpose: 'otp-secret', value: '', sensitive: true, autofill: true })
  const next: VaultEntry = { ...entry, urlRules, autoTypeRules, idpOrigins, fields, updatedAt: now }
  const coreEntry: CoreVaultEntry = {
    id: next.id, parentId: next.parentId, kind: next.kind, title: next.title, environment: next.environment,
    urls: urlRules.map((item, index) => index === 0 ? { ...item, url: entry.url } : { ...item }),
    idpOrigins, fields, autoTypeRules, tags: [...next.tags], favorite: next.favorite, createdAt: now, updatedAt: now,
    updatedByDeviceId: 'pwa-extension-session', revision: 1,
  }
  try { validateAutoTypeRules(coreEntry) } catch { return null }
  return next
}

function newEntryFromProposal(proposal: RecordedMacroProposal, space: VaultEntry['space'], now: string): VaultEntry {
  const id = `entry-rec-${proposal.proposalId}`
  return {
    id, parentId: null, kind: 'login', title: proposal.title || new URL(proposal.scopeUrl).hostname, description: '', environment: 'cloud', ownerLabel: '',
    url: proposal.scopeUrl, fields: [
      { id: `${id}-username`, label: 'ID', purpose: 'username', value: '', sensitive: false, autofill: true },
      { id: `${id}-password`, label: /* i18n-data */ 'パスワード', purpose: 'password', value: '', sensitive: true, autofill: true },
    ], tags: [], favorite: false, updatedAt: now, space,
  }
}

/**
 * Applies recorded proposals to the vault entries. Existing entries get (or replace) the rule for the scope URL and the
 * union of IdP origins; `entryId: null` creates a login entry with empty credential fields for the human to fill.
 * Proposals that cannot produce a valid rule are reported in `rejected` and leave the entries untouched.
 */
export function applyRecordedMacros(entries: VaultEntry[], proposals: RecordedMacroProposal[], options: { space?: VaultEntry['space']; now?: string } = {}): { entries: VaultEntry[]; applied: RecordedMacroProposal[]; rejected: RecordedMacroProposal[] } {
  const now = options.now ?? new Date().toISOString()
  let next = entries
  const applied: RecordedMacroProposal[] = []
  const rejected: RecordedMacroProposal[] = []
  for (const proposal of proposals) {
    const target = proposal.entryId ? next.find((entry) => entry.id === proposal.entryId && entry.kind === 'login') : undefined
    if (proposal.entryId && !target) { rejected.push(proposal); continue }
    const candidate = target ?? newEntryFromProposal(proposal, options.space ?? 'personal', now)
    if (!target && next.some(entry => entry.id === candidate.id)) { applied.push(proposal); continue }
    const updated = applyProposalToEntry(candidate, proposal, now)
    if (!updated) { rejected.push(proposal); continue }
    next = target ? next.map((entry) => entry.id === updated.id ? updated : entry) : [...next, updated]
    applied.push(proposal)
  }
  return { entries: next, applied, rejected }
}

export class PasswordCaptureSessionLostError extends Error {
  constructor() { super(t('金庫との接続が失効しました。解錠後にブラウザ拡張を再接続してください。')) }
}

export class PasswordCaptureSessionBusyError extends Error {
  constructor() { super(t('別の金庫タブがブラウザ拡張を使用中です。少し待ってから再確認してください。')) }
}

/** Only the public half and the unlock identifier leave the PWA. */
export async function registerPasswordCaptureKey(extensionId: string, key: { id: string; publicKey: string }, vaultBinding: string) {
  if (!/^[A-Za-z0-9_-]{43}$/u.test(vaultBinding)) throw new TypeError(t('金庫の識別情報を確認できません。'))
  const result = await send(extensionId, { type: 'KV_PASSWORD_CAPTURE_SESSION', id: key.id, publicKey: key.publicKey, vaultBinding }) as {
    ok?: boolean; error?: string; expiresAt?: number
  }
  if (result.error === 'VAULT_SESSION_EXPIRED') throw new PasswordCaptureSessionLostError()
  if (result.error === 'CAPTURE_SESSION_BUSY') throw new PasswordCaptureSessionBusyError()
  const { expiresAt } = result
  if (result.ok !== true || typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
    throw new Error(t('確認用の接続が失効しました。'))
  }
  return { expiresAt }
}

export interface CaptureNotice {
  id: string
  origin: string
  sessionId: string
  expiresAt: number
}

export async function listPasswordCaptureNotices(extensionId: string, sessionId: string): Promise<CaptureNotice[]> {
  const response = await send(extensionId, { type: 'KV_PASSWORD_CAPTURE_LIST', sessionId }) as {
    ok?: boolean; error?: string; candidates?: unknown[]
  }
  if (response.error === 'CAPTURE_SESSION_LOST') throw new PasswordCaptureSessionLostError()
  if (response.error === 'CAPTURE_SESSION_BUSY') throw new PasswordCaptureSessionBusyError()
  if (response.ok !== true || !Array.isArray(response.candidates)) throw new Error(t('保存候補を取得できませんでした。'))
  return response.candidates.flatMap(item => {
    if (!item || typeof item !== 'object') return []
    const { id, origin, sessionId: owner, expiresAt } = item as Record<string, unknown>
    if (typeof id !== 'string' || !id || id.length > 128 || owner !== sessionId ||
      typeof origin !== 'string' || origin.length > 2048 || typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) ||
      expiresAt <= Date.now() || expiresAt > Date.now() + 600_000) return []
    try {
      const url = new URL(origin)
      if (url.protocol !== 'https:' || origin !== url.origin) return []
    } catch { return [] }
    return [{ id, origin, sessionId, expiresAt }]
  })
}

export interface CaptureLossNotice {
  id: string
  vaultBinding: string
  discardedCount: number
  lostLockedCount: number
}

function validateCaptureLossRequest(sessionId: string, vaultBinding: string): void {
  if (typeof sessionId !== 'string' || sessionId.length === 0 || sessionId.length > 128 ||
    typeof vaultBinding !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(vaultBinding)) {
    throw new TypeError(t('保存候補の接続を確認できません。'))
  }
}

export async function getPasswordCaptureLossNotice(extensionId: string, sessionId: string, vaultBinding: string): Promise<CaptureLossNotice | null> {
  validateCaptureLossRequest(sessionId, vaultBinding)
  const response = await send(extensionId, { type: 'KV_PASSWORD_CAPTURE_LOSS_NOTICE', sessionId, vaultBinding }) as {
    ok?: boolean; error?: string; notice?: unknown
  }
  if (response.error === 'CAPTURE_SESSION_LOST') throw new PasswordCaptureSessionLostError()
  if (response.error === 'CAPTURE_SESSION_BUSY') throw new PasswordCaptureSessionBusyError()
  if (response.ok !== true) {
    throw new Error(t('保存候補の状態を確認できませんでした。'))
  }
  if (response.notice === null) return null
  if (!response.notice || typeof response.notice !== 'object') throw new Error(t('保存候補の状態を確認できませんでした。'))
  const notice = response.notice as Record<string, unknown>
  if (typeof notice.id !== 'string' || !notice.id || notice.id.length > 128 || notice.vaultBinding !== vaultBinding ||
    !Number.isSafeInteger(notice.discardedCount) || (notice.discardedCount as number) < 0 ||
    !Number.isSafeInteger(notice.lostLockedCount) || (notice.lostLockedCount as number) < 0 ||
    (notice.discardedCount as number) + (notice.lostLockedCount as number) <= 0) {
    throw new Error(t('保存候補の状態を確認できませんでした。'))
  }
  return {
    id: notice.id,
    vaultBinding,
    discardedCount: notice.discardedCount as number,
    lostLockedCount: notice.lostLockedCount as number,
  }
}

export async function acknowledgePasswordCaptureLossNotice(extensionId: string, sessionId: string, vaultBinding: string, noticeId: string): Promise<boolean> {
  validateCaptureLossRequest(sessionId, vaultBinding)
  if (typeof noticeId !== 'string' || !noticeId || noticeId.length > 128) throw new TypeError(t('保存候補の接続を確認できません。'))
  const response = await send(extensionId, {
    type: 'KV_PASSWORD_CAPTURE_LOSS_ACK', sessionId, vaultBinding, noticeId,
  }) as { ok?: boolean; error?: string; acknowledged?: boolean }
  if (response.error === 'CAPTURE_SESSION_LOST') throw new PasswordCaptureSessionLostError()
  if (response.error === 'CAPTURE_SESSION_BUSY') throw new PasswordCaptureSessionBusyError()
  if (response.ok !== true || typeof response.acknowledged !== 'boolean') throw new Error(t('保存候補の通知を確認できませんでした。'))
  return response.acknowledged
}

export async function openPasswordCapture(extensionId: string, notice: CaptureNotice) {
  const result = await send(extensionId, { type: 'KV_PASSWORD_CAPTURE_OPEN', sessionId: notice.sessionId, id: notice.id, origin: notice.origin }) as {
    ok?: boolean; envelope?: import('../../extension/password-capture-envelope.js').PasswordCaptureEnvelope
  }
  const envelope = result.envelope
  if (result.ok !== true || !envelope || envelope.id !== notice.id || envelope.sessionId !== notice.sessionId ||
    envelope.expiresAt !== notice.expiresAt || envelope.expiresAt <= Date.now()) throw new Error(t('候補が失効しました。'))
  return envelope
}

export async function acknowledgePasswordCapture(extensionId: string, sessionId: string, id: string): Promise<void> {
  const response = await send(extensionId, { type: 'KV_PASSWORD_CAPTURE_ACK', sessionId, ids: [id] })
  if (response.ok !== true) throw new Error(t('保存結果を拡張へ通知できませんでした。'))
}

export async function discardPasswordCaptureCandidate(extensionId: string, notice: CaptureNotice): Promise<void> {
  const response = await send(extensionId, {
    type: 'KV_PASSWORD_CAPTURE_DISCARD', sessionId: notice.sessionId, id: notice.id, origin: notice.origin,
  })
  if (response.ok !== true) throw new Error(t('拡張の保存候補を削除できませんでした。'))
}
