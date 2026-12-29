import type { SpaceKind, VaultEntry } from '../vault/types'
import { completePath, indexBySpace, type SecurityFinding } from './passwordSecurity'
import { hostIsUnder, hostOf } from './siteHost'
import { getFormatLocale, t } from '../../i18n/translate'

// Site breach notice (when a site in the vault is reported breached, urge the
// person to change the ID and the password there).
// The public breach list of Have I Been Pwned is asked for whole, with no query, and matched against the
// vault sites here on the device. The vault URLs, IDs and passwords never leave the device: asking with
// ?domain= would tell the service which sites are in the vault, so it is not used.
export const SITE_BREACHES_ENDPOINT = 'https://haveibeenpwned.com/api/v3/breaches'

/** The list is asked for again once it is this old (once a day, automatically). */
export const SITE_BREACH_REFRESH_MS = 86_400_000

export interface SiteBreach {
  /** HIBP's stable name, e.g. "Adobe". */
  name: string
  title: string
  /** Lower-case host the breach is about, e.g. "adobe.com". */
  domain: string
  /** The day the data was taken (YYYY-MM-DD). */
  breachDate: string
  /** The day it became publicly known through HIBP (ISO). */
  addedDate: string
  /** true when passwords were among the leaked data. */
  passwords: boolean
}

export interface SiteBreachList {
  fetchedAt: string
  breaches: SiteBreach[]
}

export interface SiteBreachRow {
  space: SpaceKind
  id: string
  path: string
  breaches: SiteBreach[]
}

/** Keeps the breaches that name a site; made-up, spam-list and retired ones are dropped. */
export function parseBreachList(raw: unknown): SiteBreach[] {
  if (!Array.isArray(raw)) throw new Error('breach list is not an array')
  const breaches: SiteBreach[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue
    const record = item as Record<string, unknown>
    if (record.IsFabricated || record.IsSpamList || record.IsRetired) continue
    const domain = typeof record.Domain === 'string' ? record.Domain.trim().toLowerCase().replace(/\.$/u, '') : ''
    const breachDate = typeof record.BreachDate === 'string' ? record.BreachDate : ''
    const name = typeof record.Name === 'string' ? record.Name.trim() : ''
    if (!name || !domain || !/^\d{4}-\d{2}-\d{2}$/u.test(breachDate)) continue
    breaches.push({
      name,
      title: String(record.Title ?? name),
      domain,
      breachDate,
      addedDate: typeof record.AddedDate === 'string' ? record.AddedDate : '',
      passwords: Array.isArray(record.DataClasses) && record.DataClasses.includes('Passwords'),
    })
  }
  return breaches
}

/** Asks for the whole public list. Takes no argument on purpose: nothing from the vault goes into the request. */
export async function fetchSiteBreaches(): Promise<SiteBreachList> {
  const response = await fetch(SITE_BREACHES_ENDPOINT, { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer' })
  if (!response.ok) throw new Error(`breaches ${response.status}`)
  return { fetchedAt: new Date().toISOString(), breaches: parseBreachList(await response.json()) }
}

export function needsBreachRefresh(fetchedAt: string | null, now: Date = new Date()): boolean {
  const time = fetchedAt ? Date.parse(fetchedAt) : Number.NaN
  return !Number.isFinite(time) || now.getTime() - time >= SITE_BREACH_REFRESH_MS
}

/**
 * The breaches of this login's site that its password predates. The day counted from is the recorded
 * change day, or the last update when none was recorded (as the update deadline does). An unreadable day
 * is taken as "before": a warning that turns out unneeded costs less than a missed one.
 */
export function matchSiteBreaches(entry: VaultEntry, breaches: readonly SiteBreach[]): SiteBreach[] {
  if (entry.archived || entry.kind !== 'login' || entry.signInWith) return []
  const host = hostOf(entry.url)
  if (!host) return []
  const changed = Date.parse(entry.passwordChangedAt || entry.updatedAt)
  return breaches.filter(breach => hostIsUnder(host, breach.domain)
    && !(Number.isFinite(changed) && changed >= Date.parse(breach.breachDate)))
}

/** The logins to change, for the security screen. */
export function buildSiteBreachAudit(entries: readonly VaultEntry[], breaches: readonly SiteBreach[]): SiteBreachRow[] {
  if (!breaches.length) return []
  const index = indexBySpace(entries)
  const rows: SiteBreachRow[] = []
  for (const entry of entries) {
    const hits = matchSiteBreaches(entry, breaches)
    if (hits.length) rows.push({ space: entry.space, id: entry.id, path: completePath(index, entry), breaches: hits })
  }
  return rows
}

/** "2013-10-04" -> "2013/10/4" in Japanese, "10/4/2013" in English. */
function breachDay(day: string): string {
  // Read and written as UTC, so the time zone cannot shift the day.
  const date = new Date(`${day}T00:00:00Z`)
  return Number.isFinite(date.getTime()) ? date.toLocaleDateString(getFormatLocale(), { timeZone: 'UTC' }) : day
}

/** One breach as the person reads it: "Adobe (adobe.com) · breached 2013/10/4 · passwords included". */
export function breachLine(hit: SiteBreach): string {
  const values = { title: hit.title, domain: hit.domain, breachDay: breachDay(hit.breachDate) }
  return hit.passwords ? t('{title}（{domain}）・{breachDay} の流出・パスワードを含む', values) : t('{title}（{domain}）・{breachDay} の流出', values)
}

/** The notice shown on the entry, or null when its site is not in the list. */
export function siteBreachFinding(entry: VaultEntry, breaches: readonly SiteBreach[]): SecurityFinding | null {
  const hits = matchSiteBreaches(entry, breaches)
  if (!hits.length) return null
  return {
    code: 'site-breach', level: 'danger', title: t('このサイトで流出が報じられました'),
    detail: t('パスワードを最後に変えた日より後の流出です。ID（変えられる場合）とパスワードを変えてください。下の欄から、サイトの変更のページへ進めます。'),
    relatedPaths: hits.map(breachLine),
  }
}
