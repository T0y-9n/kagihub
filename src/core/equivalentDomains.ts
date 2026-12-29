/**
 * Equivalent domains (Bitwarden "Equivalent domains"): groups of domains that belong to one site, so a
 * login saved for apple.com is offered on icloud.com. A host belongs to a group domain when it is that
 * domain or one of its subdomains (`appleid.apple.com` belongs to `apple.com`).
 *
 * The bundled groups can be switched off one by one and the person can add their own. Both choices live
 * in the encrypted settings of the personal document under `equivalentDomains`, never in localStorage.
 * Equivalence only widens host and subdomain URL rules: exact rules and path-prefix rules (a path on
 * another domain means nothing) are never widened.
 */
import type { UrlRule, VaultSettings } from './types'

export interface EquivalentDomainGroup {
  /** Stable id stored in `excludedDefaults` when the person switches the group off. */
  id: string
  domains: readonly string[]
}

export interface EquivalentDomainSettings {
  /** The person's own groups, each at least two normalized domains. */
  custom: string[][]
  /** Ids of bundled groups the person switched off. */
  excludedDefaults: string[]
}

export type EquivalentDomainGroups = readonly (readonly string[])[]

export const EQUIVALENT_DOMAINS_SETTING = 'equivalentDomains'
export const EMPTY_EQUIVALENT_DOMAIN_SETTINGS: EquivalentDomainSettings = Object.freeze({ custom: [], excludedDefaults: [] }) as EquivalentDomainSettings

/** The groups shipped with the app: sites that share one sign-in across several domains. */
export const DEFAULT_EQUIVALENT_DOMAIN_GROUPS: readonly EquivalentDomainGroup[] = [
  { id: 'apple', domains: ['apple.com', 'icloud.com', 'me.com'] },
  { id: 'google', domains: ['google.com', 'google.co.jp', 'youtube.com', 'gmail.com'] },
  { id: 'microsoft', domains: ['microsoft.com', 'live.com', 'outlook.com', 'hotmail.com', 'office.com', 'microsoft365.com'] },
  { id: 'amazon', domains: ['amazon.co.jp', 'amazon.com'] },
  { id: 'rakuten', domains: ['rakuten.co.jp', 'rakuten.com'] },
  { id: 'au', domains: ['au.com', 'auone.jp'] },
  { id: 'line', domains: ['line.me', 'line.biz'] },
  { id: 'dmm', domains: ['dmm.com', 'dmm.co.jp'] },
  { id: 'pixiv', domains: ['pixiv.net', 'booth.pm', 'fanbox.cc'] },
  { id: 'ameba', domains: ['ameba.jp', 'ameblo.jp'] },
  { id: 'jal', domains: ['jal.co.jp', 'jal.com'] },
  { id: 'nintendo', domains: ['nintendo.com', 'nintendo.co.jp', 'nintendo.net'] },
  { id: 'playstation', domains: ['playstation.com', 'sony.com', 'sonyentertainmentnetwork.com'] },
  { id: 'steam', domains: ['steampowered.com', 'steamcommunity.com'] },
  { id: 'epic', domains: ['epicgames.com', 'unrealengine.com', 'fortnite.com'] },
  { id: 'facebook', domains: ['facebook.com', 'messenger.com'] },
  { id: 'x', domains: ['x.com', 'twitter.com'] },
  { id: 'dropbox', domains: ['dropbox.com', 'getdropbox.com'] },
  { id: 'paypal', domains: ['paypal.com', 'paypal.me'] },
  { id: 'ebay', domains: ['ebay.com', 'ebay.co.uk', 'ebay.de'] },
  { id: 'atlassian', domains: ['atlassian.com', 'atlassian.net', 'bitbucket.org', 'trello.com'] },
  { id: 'adobe', domains: ['adobe.com', 'adobelogin.com'] },
  { id: 'mozilla', domains: ['mozilla.org', 'firefox.com'] },
  { id: 'zoom', domains: ['zoom.us', 'zoom.com'] },
  { id: 'uber', domains: ['uber.com', 'ubereats.com'] },
]

const DEFAULT_IDS = new Set(DEFAULT_EQUIVALENT_DOMAIN_GROUPS.map(group => group.id))
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u
// Second-level names that are registries, not sites ("co.jp", "com.au"). A group domain like that
// would make every site under it one site; there is no public-suffix list in this app, so these
// common shapes are refused by name.
const REGISTRY_SECOND_LEVEL = new Set(['ac', 'ad', 'co', 'com', 'ed', 'edu', 'go', 'gov', 'gr', 'lg', 'ne', 'net', 'or', 'org'])
const MAX_GROUP_DOMAINS = 20
const MAX_CUSTOM_GROUPS = 100
const MAX_EQUIVALENT_HOSTS = 50

/** A registrable-looking host name from what the person typed (URL or bare name), or null. */
export function normalizeEquivalentDomain(input: string): string | null {
  const trimmed = input.normalize('NFKC').trim().replace(/^\*\./u, '')
  if (!trimmed) return null
  let hostname: string
  try { hostname = new URL(trimmed.includes('://') ? trimmed : `https://${trimmed}`).hostname.toLowerCase() } catch { return null }
  if (hostname.endsWith('.')) return null
  const labels = hostname.split('.')
  if (labels.length < 2 || !labels.every(label => LABEL.test(label))) return null
  // An IPv4 address passes the label test; a top-level name is never all digits.
  if (/^[0-9]+$/u.test(labels[labels.length - 1]!)) return null
  if (labels.length === 2 && labels[1]!.length === 2 && REGISTRY_SECOND_LEVEL.has(labels[0]!)) return null
  return hostname
}

// Stored groups drop the values that are not domains (written by an older or foreign client) and keep the rest.
function normalizeGroup(values: readonly unknown[]): string[] | null {
  const domains: string[] = []
  for (const value of values) {
    const domain = typeof value === 'string' ? normalizeEquivalentDomain(value) : null
    if (domain && !domains.includes(domain)) domains.push(domain)
  }
  return domains.length >= 2 && domains.length <= MAX_GROUP_DOMAINS ? domains : null
}

/** The stored choice, dropping anything malformed instead of failing the unlock. */
export function equivalentDomainSettingsFromSettings(settings: VaultSettings | undefined): EquivalentDomainSettings {
  const stored = settings?.[EQUIVALENT_DOMAINS_SETTING]
  if (!stored || typeof stored !== 'object' || Array.isArray(stored)) return { custom: [], excludedDefaults: [] }
  const { custom, excludedDefaults } = stored as { custom?: unknown; excludedDefaults?: unknown }
  return {
    custom: (Array.isArray(custom) ? custom : [])
      .flatMap(group => { const normalized = Array.isArray(group) ? normalizeGroup(group) : null; return normalized ? [normalized] : [] })
      .slice(0, MAX_CUSTOM_GROUPS),
    excludedDefaults: [...new Set((Array.isArray(excludedDefaults) ? excludedDefaults : [])
      .filter((id): id is string => typeof id === 'string' && DEFAULT_IDS.has(id)))],
  }
}

export function equivalentDomainSettings(value: EquivalentDomainSettings): VaultSettings {
  return { [EQUIVALENT_DOMAINS_SETTING]: { custom: value.custom.map(group => [...group]), excludedDefaults: [...value.excludedDefaults] } }
}

/** The groups in force: the bundled ones not switched off, then the person's own. */
export function resolveEquivalentDomainGroups(settings: EquivalentDomainSettings): string[][] {
  const excluded = new Set(settings.excludedDefaults)
  return [
    ...DEFAULT_EQUIVALENT_DOMAIN_GROUPS.filter(group => !excluded.has(group.id)).map(group => [...group.domains]),
    ...settings.custom.map(group => [...group]),
  ]
}

function belongsTo(hostname: string, domain: string): boolean {
  return hostname === domain || hostname.endsWith(`.${domain}`)
}

/** The other domains of every group the host belongs to (sorted, without the ones it already belongs to). */
export function equivalentHostsFor(hostname: string, groups: EquivalentDomainGroups): string[] {
  const host = hostname.toLowerCase()
  const found = new Set<string>()
  for (const group of groups) {
    if (!group.some(domain => belongsTo(host, domain))) continue
    for (const domain of group) if (!belongsTo(host, domain)) found.add(domain)
  }
  return [...found].sort()
}

/** True when two different hosts belong to domains of one group. The same host is an ordinary match, not this. */
export function hostsAreEquivalent(left: string, right: string, groups: EquivalentDomainGroups): boolean {
  const a = left.toLowerCase(), b = right.toLowerCase()
  if (a === b) return false
  return groups.some(group => group.some(domain => belongsTo(a, domain)) && group.some(domain => belongsTo(b, domain)))
}

export function ruleAllowsEquivalence(rule: Pick<UrlRule, 'mode'>): boolean {
  return rule.mode === 'host' || rule.mode === 'subdomain'
}

/** The hosts an entry may also be offered on, from its host and subdomain rules only. */
export function equivalentHostsForUrlRules(rules: readonly UrlRule[], groups: EquivalentDomainGroups): string[] {
  const found = new Set<string>()
  for (const rule of rules) {
    if (!ruleAllowsEquivalence(rule)) continue
    let hostname: string
    try { hostname = new URL(rule.url).hostname } catch { continue }
    for (const host of equivalentHostsFor(hostname, groups)) found.add(host)
  }
  return [...found].sort().slice(0, MAX_EQUIVALENT_HOSTS)
}

export function setDefaultEquivalentGroupEnabled(settings: EquivalentDomainSettings, id: string, enabled: boolean): EquivalentDomainSettings {
  const excluded = settings.excludedDefaults.filter(item => item !== id)
  return { custom: settings.custom, excludedDefaults: enabled || !DEFAULT_IDS.has(id) ? excluded : [...excluded, id] }
}

export type AddEquivalentGroupResult = { ok: true; settings: EquivalentDomainSettings } | { ok: false; reason: 'too-few' | 'invalid' | 'too-many' }

/** Adds a group from text with domains separated by commas, spaces or new lines. */
export function addCustomEquivalentGroup(settings: EquivalentDomainSettings, text: string): AddEquivalentGroupResult {
  const parts = text.split(/[\s,、，]+/u).filter(Boolean)
  const domains: string[] = []
  for (const part of parts) {
    const domain = normalizeEquivalentDomain(part)
    if (!domain) return { ok: false, reason: 'invalid' }
    if (!domains.includes(domain)) domains.push(domain)
  }
  if (domains.length < 2) return { ok: false, reason: 'too-few' }
  if (domains.length > MAX_GROUP_DOMAINS || settings.custom.length >= MAX_CUSTOM_GROUPS) return { ok: false, reason: 'too-many' }
  return { ok: true, settings: { custom: [...settings.custom, domains], excludedDefaults: settings.excludedDefaults } }
}

export function removeCustomEquivalentGroup(settings: EquivalentDomainSettings, index: number): EquivalentDomainSettings {
  return { custom: settings.custom.filter((_, position) => position !== index), excludedDefaults: settings.excludedDefaults }
}
