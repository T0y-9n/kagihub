import type { SpaceKind, VaultEntry } from '../vault/types'
import { completePath, indexBySpace } from './passwordSecurity'
import { t } from '../../i18n/translate'

// Unsecured websites, like 1Password's Watchtower.
// A login whose address is http:// sends what is typed there without encryption. Only the saved addresses are
// read; nothing is fetched to see whether the site answers on https (no traffic leaves the device).
// Devices on the local network (loopback, bare and .local names, private and link-local addresses) are left out: a router or a NAS
// often has no certificate, and flagging it would only teach the person to ignore the check.

export interface UnsecuredSiteRow {
  space: SpaceKind
  id: string
  path: string
  /** The http addresses of the entry outside the local network, in the order they are saved. */
  urls: string[]
}

/** true for a host on this computer or the local network, which the check leaves out. */
export function isLocalNetworkHost(host: string): boolean {
  const name = host.toLowerCase().replace(/^\[|\]$/gu, '').replace(/\.$/u, '')
  if (name === 'localhost' || name === '::1' || name.endsWith('.localhost') || name.endsWith('.test')) return true
  // An IPv6 address: link-local (fe80::/10) and unique local (fc00::/7).
  if (name.includes(':')) return /^(?:fe[89ab]|f[cd])[0-9a-f]{0,2}:/u.test(name)
  // Names that only a local network answers for: a bare host name, mDNS and the usual home-router suffixes.
  if (!name.includes('.') || /\.(?:local|lan|internal|home\.arpa)$/u.test(name)) return name !== ''
  const octets = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/u.exec(name)?.slice(1).map(Number)
  if (!octets || octets.some(octet => octet > 255)) return false
  const [first, second] = octets as [number, number]
  return first === 127 || first === 10 || (first === 172 && second >= 16 && second <= 31) || (first === 192 && second === 168) || (first === 169 && second === 254)
}

function isUnsecured(url: string): boolean {
  try {
    const parsed = new URL(url.trim())
    return parsed.protocol === 'http:' && !isLocalNetworkHost(parsed.hostname)
  } catch {
    return false
  }
}

/** Every saved login address of the entry (the main one and the URL rules) that is http outside the local network. */
export function unsecuredUrls(entry: Pick<VaultEntry, 'url' | 'urlRules'>): string[] {
  const found: string[] = []
  for (const url of [entry.url, ...(entry.urlRules ?? []).map(rule => rule.url)]) {
    if (url && isUnsecured(url) && !found.includes(url)) found.push(url)
  }
  return found
}

export function buildUnsecuredSiteAudit(entries: readonly VaultEntry[]): UnsecuredSiteRow[] {
  const index = indexBySpace(entries)
  const rows: UnsecuredSiteRow[] = []
  for (const entry of entries) {
    if (entry.archived || entry.kind !== 'login') continue
    const urls = unsecuredUrls(entry)
    if (urls.length) rows.push({ space: entry.space, id: entry.id, path: completePath(index, entry), urls })
  }
  return rows
}

const toHttps = (url: string) => isUnsecured(url) ? url.trim().replace(/^http:/iu, 'https:') : url

/**
 * The entry with only the scheme of its unsecured addresses changed to https (host, port, path and the local
 * addresses stay as they are). Saved through the ordinary path, the previous version is kept in the history.
 */
export function upgradeEntryToHttps(entry: VaultEntry, canWriteShared: boolean): VaultEntry {
  if (entry.space === 'shared' && !canWriteShared) throw new Error(t('共有金庫の編集権限が必要です。'))
  return {
    ...entry,
    url: toHttps(entry.url),
    ...(entry.urlRules ? { urlRules: entry.urlRules.map(rule => ({ ...rule, url: toHttps(rule.url) })) } : {}),
  }
}
