import type { SpaceKind, VaultEntry } from '../vault/types'
import { completePath, indexBySpace, type SecurityFinding } from './passwordSecurity'
import { hostIsUnder, hostOf } from './siteHost'
import { t } from '../../i18n/translate'

// Two-factor notice (like 1Password's Watchtower).
// The public list of 2fa.directory names the sites that accept an authenticator app (TOTP). It is asked for
// whole, with no query, and matched against the vault sites here on the device; the vault URLs never leave.
export const TWO_FACTOR_SITES_ENDPOINT = 'https://api.2fa.directory/v3/totp.json'

export interface TwoFactorSite {
  name: string
  /** Lower-case domains: the main one first, then the additional ones. */
  domains: string[]
  /** The site's own page on setting it up, when the list has one. */
  documentation?: string
}

export interface TwoFactorList {
  fetchedAt: string
  sites: TwoFactorSite[]
}

export interface TwoFactorRow {
  space: SpaceKind
  id: string
  path: string
  site: TwoFactorSite
}

const domainOf = (value: unknown) => typeof value === 'string' ? value.trim().toLowerCase().replace(/\.$/u, '') : ''

/** Reads the [name, { domain, additional-domains, documentation }] pairs of the list. */
export function parseTwoFactorList(raw: unknown): TwoFactorSite[] {
  if (!Array.isArray(raw)) throw new Error('two-factor list is not an array')
  const sites: TwoFactorSite[] = []
  for (const item of raw) {
    if (!Array.isArray(item) || typeof item[0] !== 'string' || !item[1] || typeof item[1] !== 'object') continue
    const record = item[1] as Record<string, unknown>
    const extra = Array.isArray(record['additional-domains']) ? record['additional-domains'].map(domainOf) : []
    const domains = [domainOf(record.domain), ...extra].filter(Boolean)
    if (!domains.length) continue
    const documentation = typeof record.documentation === 'string' && record.documentation.startsWith('https://') ? record.documentation : undefined
    sites.push({ name: item[0], domains, ...(documentation ? { documentation } : {}) })
  }
  return sites
}

/** Asks for the whole public list. Takes no argument on purpose: nothing from the vault goes into the request. */
export async function fetchTwoFactorSites(): Promise<TwoFactorList> {
  const response = await fetch(TWO_FACTOR_SITES_ENDPOINT, { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer' })
  if (!response.ok) throw new Error(`two-factor ${response.status}`)
  return { fetchedAt: new Date().toISOString(), sites: parseTwoFactorList(await response.json()) }
}

/** The listed site of this login, or null. */
export function matchTwoFactorSite(entry: VaultEntry, sites: readonly TwoFactorSite[]): TwoFactorSite | null {
  if (entry.kind !== 'login') return null
  const host = hostOf(entry.url)
  if (!host) return null
  return sites.find(site => site.domains.some(domain => hostIsUnder(host, domain))) ?? null
}

/** Archived logins, and logins whose second step belongs to the service they sign in with, are not asked about. */
const outOfScope = (entry: VaultEntry) => Boolean(entry.archived || entry.signInWith)
const keepsOneTimeCode = (entry: VaultEntry) => entry.fields.some(field => field.purpose === 'otp-secret' && field.value)

/** The notice shown on the entry: the site accepts an authenticator app and the login keeps no one-time code. */
export function twoFactorFinding(entry: VaultEntry, sites: readonly TwoFactorSite[]): SecurityFinding | null {
  if (outOfScope(entry) || keepsOneTimeCode(entry)) return null
  const site = matchTwoFactorSite(entry, sites)
  if (!site) return null
  return {
    code: 'two-factor-available', level: 'warning', title: t('二段階認証が使えます'),
    detail: t('{name} は認証アプリの二段階認証（ワンタイムパスワード）に対応しています。サイトで設定し、その鍵をこの項目の「ワンタイムパスワード」の欄に保存すると、ここで番号を出せます。SMS などで設定済みなら、この知らせは気にしなくて構いません。', { name: site.name }),
    ...(site.documentation ? { link: site.documentation } : {}),
  }
}

/** The logins that could add an authenticator app, for the security screen. */
export function buildTwoFactorAudit(entries: readonly VaultEntry[], sites: readonly TwoFactorSite[]): TwoFactorRow[] {
  if (!sites.length) return []
  const index = indexBySpace(entries)
  const rows: TwoFactorRow[] = []
  for (const entry of entries) {
    if (outOfScope(entry) || keepsOneTimeCode(entry)) continue
    const site = matchTwoFactorSite(entry, sites)
    if (site) rows.push({ space: entry.space, id: entry.id, path: completePath(index, entry), site })
  }
  return rows
}
