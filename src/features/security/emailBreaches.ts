/**
 * E-mail breach watch: asks Have I Been Pwned (breachedaccount API) whether an address from the vault
 * appears in a known breach. Unlike the password check (k-anonymity), the address itself is sent, so the
 * watch is off until the person turns it on after reading EMAIL_BREACH_CONSENT, and it runs only when the
 * person presses the button (never on a timer). The API key and the addresses left out live in the
 * encrypted personal settings, never in localStorage. Nothing here sends anything anywhere but HIBP.
 */
import type { VaultSettings } from '../../core'
import type { SpaceKind, VaultEntry } from '../vault/types'
import { resolveUsableEntryReferences } from '../vault/fieldReferences'
import { completePath, indexBySpace } from './passwordSecurity'
import { t, tKey } from '../../i18n/translate'

export const HIBP_BREACHED_ACCOUNT_ENDPOINT = 'https://haveibeenpwned.com/api/v3/breachedaccount/'
/** HIBP asks every keyed request to name the application in the user-agent header. */
export const HIBP_USER_AGENT = 'Key-Vault'
export const EMAIL_BREACH_SETTING = 'emailBreachWatch'
export const EMAIL_BREACH_CONSENT = tKey('入にすると、調べるたびにメールアドレスそのものが Have I Been Pwned（haveibeenpwned.com）へ送られます。パスワードの照合と違い、伏せた形にはなりません。送るのは「漏えいを調べる」を押した時だけで、宛先は下の一覧で外せます。')

export interface EmailBreachWatch {
  enabled: boolean
  /** The person's own HIBP API key. */
  apiKey: string
  /** Lower-cased addresses the person left out of the lookup. */
  excluded: string[]
}

export const DEFAULT_EMAIL_BREACH_WATCH: EmailBreachWatch = { enabled: false, apiKey: String(), excluded: [] }

export function emailBreachWatchFromSettings(settings: VaultSettings | undefined): EmailBreachWatch {
  const value = settings?.[EMAIL_BREACH_SETTING]
  if (!value || typeof value !== 'object') return { ...DEFAULT_EMAIL_BREACH_WATCH, excluded: [] }
  const stored = value as Record<string, unknown>
  return {
    enabled: stored.enabled === true,
    apiKey: typeof stored.apiKey === 'string' ? stored.apiKey : '',
    excluded: Array.isArray(stored.excluded) ? stored.excluded.filter((item): item is string => typeof item === 'string') : [],
  }
}

export function emailBreachWatchSettings(watch: EmailBreachWatch): VaultSettings {
  return { [EMAIL_BREACH_SETTING]: { enabled: watch.enabled, apiKey: watch.apiKey, excluded: [...watch.excluded] } }
}

/** The key as the window shows it: only the last four characters, and nothing at all for a short key. */
export function maskApiKey(key: string): string {
  if (!key) return ''
  return key.length < 8 ? '••••' : `••••••••${key.slice(-4)}`
}

export interface EmailAccountUse { space: SpaceKind; id: string; path: string }
export interface EmailAccount { address: string; entries: EmailAccountUse[] }

const ADDRESS_PURPOSES = new Set(['username', 'email', 'server-username', 'passkey-username'])
const ADDRESS_SHAPE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/u

/** Address-shaped user names and e-mail fields of the live items, once each (case does not matter). */
export function collectEmailAccounts(entries: readonly VaultEntry[]): EmailAccount[] {
  const usable = resolveUsableEntryReferences(entries)
  const index = indexBySpace(usable)
  const accounts = new Map<string, EmailAccount>()
  for (const entry of usable) {
    if (entry.archived || entry.kind === 'group') continue
    for (const field of entry.fields) {
      if (!ADDRESS_PURPOSES.has(field.purpose)) continue
      const address = field.value.trim().toLowerCase()
      if (!ADDRESS_SHAPE.test(address)) continue
      const account = accounts.get(address) ?? { address, entries: [] }
      if (!account.entries.some(use => use.space === entry.space && use.id === entry.id)) {
        // The path index holds logins and folders only; other kinds get their title after the space name.
        const path = completePath(index, entry)
        account.entries.push({ space: entry.space, id: entry.id, path: path.endsWith(entry.title) ? path : `${path} / ${entry.title}` })
      }
      accounts.set(address, account)
    }
  }
  return [...accounts.values()].sort((a, b) => a.address.localeCompare(b.address))
}

export function breachedAccountUrl(account: string): string {
  return `${HIBP_BREACHED_ACCOUNT_ENDPOINT}${encodeURIComponent(account)}?truncateResponse=false`
}

/** What came back from HIBP. A transport throws only when no answer arrived at all. */
export interface HibpReply { status: number; body: string; retryAfter: string | null }
export type HibpTransport = (account: string, apiKey: string) => Promise<HibpReply>

/**
 * The plain fetch transport. HIBP does not allow CORS for keyed APIs, so a browser page cannot use it;
 * the desktop app sends the same request from Rust (src-tauri/src/hibp_account.rs) instead.
 */
export const fetchHibpTransport: HibpTransport = async (account, apiKey) => {
  const headers: Record<string, string> = { 'user-agent': HIBP_USER_AGENT }
  if (apiKey) headers['hibp-api-key'] = apiKey
  const response = await fetch(breachedAccountUrl(account), { headers, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer' })
  return { status: response.status, body: await response.text(), retryAfter: response.headers.get('retry-after') }
}

const DEFAULT_RETRY_AFTER = 2
const LONGEST_WAIT = 60
/** HIBP sends whole seconds; a missing or broken header waits a little, and a huge one is capped. */
export function retryAfterSeconds(header: string | null): number {
  const seconds = Number(header)
  if (!header || !Number.isFinite(seconds) || seconds < 0) return DEFAULT_RETRY_AFTER
  return Math.min(Math.ceil(seconds), LONGEST_WAIT)
}

export interface AccountBreach { name: string; title: string; domain: string; breachDate: string; dataClasses: string[] }

export function parseBreachedAccount(body: string): AccountBreach[] {
  let value: unknown
  try { value = JSON.parse(body) } catch { return [] }
  if (!Array.isArray(value)) return []
  return value.flatMap((item): AccountBreach[] => {
    if (!item || typeof item !== 'object') return []
    const row = item as Record<string, unknown>
    if (typeof row.Name !== 'string') return []
    const text = (key: string) => typeof row[key] === 'string' ? row[key] as string : ''
    return [{
      name: row.Name, title: text('Title') || row.Name, domain: text('Domain'), breachDate: text('BreachDate'),
      dataClasses: Array.isArray(row.DataClasses) ? row.DataClasses.filter((kind): kind is string => typeof kind === 'string') : [],
    }]
  })
}

export type EmailBreachStop = 'unauthorized' | 'rate-limited' | 'network' | 'forbidden' | 'error'
export type AccountResult = { address: string; state: 'breached'; breaches: AccountBreach[] } | { address: string; state: 'clean' }

export interface EmailBreachReport {
  checkedAt: string
  results: AccountResult[]
  /** Why the lookup stopped before the end, or null when every address was asked. */
  stopped: EmailBreachStop | null
  /** Addresses that were not asked because the lookup stopped. */
  unchecked: string[]
}

export function emailBreachStopMessage(stop: EmailBreachStop): string {
  switch (stop) {
    case 'unauthorized': return t('Have I Been Pwned が API キーを受け付けませんでした（401）。キーを確かめて貼り直してください。')
    case 'rate-limited': return t('ご契約のプランの回数の上限に当たりました（429）。待っても空かなかったので止めました。少し置いてから、もう一度押してください。')
    case 'network': return t('Have I Been Pwned へつながりませんでした。回線を確かめて、もう一度押してください。')
    case 'forbidden': return t('Have I Been Pwned に断られました（403）。キーの契約でこの照合が使えるかを確かめてください。')
    case 'error': return t('Have I Been Pwned から思わぬ答えが返りました。少し置いてから、もう一度押してください。')
  }
}

const RATE_LIMIT_ATTEMPTS = 4

/**
 * Ask HIBP about each address in turn. A 429 waits as long as retry-after says (plus a margin, as HIBP
 * advises) and asks again; any other refusal stops the whole lookup, because it would refuse the rest too.
 */
export async function checkEmailBreaches(accounts: readonly string[], apiKey: string, options: {
  transport: HibpTransport
  sleep?: (milliseconds: number) => Promise<void>
  onProgress?: (done: number, total: number) => void
}): Promise<EmailBreachReport> {
  const sleep = options.sleep ?? (milliseconds => new Promise<void>(resolve => setTimeout(resolve, milliseconds)))
  const results: AccountResult[] = []
  const stop = (stopped: EmailBreachStop, from: number): EmailBreachReport =>
    ({ checkedAt: new Date().toISOString(), results, stopped, unchecked: accounts.slice(from) })
  for (let index = 0; index < accounts.length; index += 1) {
    const address = accounts[index]
    let reply: HibpReply | null = null
    for (let attempt = 0; attempt < RATE_LIMIT_ATTEMPTS; attempt += 1) {
      try { reply = await options.transport(address, apiKey) } catch { return stop('network', index) }
      if (reply.status !== 429) break
      if (attempt < RATE_LIMIT_ATTEMPTS - 1) await sleep(retryAfterSeconds(reply.retryAfter) * 1000 + 500)
    }
    if (!reply) return stop('network', index)
    if (reply.status === 200) {
      // HIBP answers 404 for a clean address, so a 200 without one readable breach is not an answer to show.
      const breaches = parseBreachedAccount(reply.body)
      if (!breaches.length) return stop('error', index)
      results.push({ address, state: 'breached', breaches })
    }
    else if (reply.status === 404) results.push({ address, state: 'clean' })
    else if (reply.status === 401) return stop('unauthorized', index)
    else if (reply.status === 429) return stop('rate-limited', index)
    else if (reply.status === 403) return stop('forbidden', index)
    else return stop('error', index)
    options.onProgress?.(index + 1, accounts.length)
  }
  return { checkedAt: new Date().toISOString(), results, stopped: null, unchecked: [] }
}
