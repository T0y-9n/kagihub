import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import {
  DEFAULT_EMAIL_BREACH_WATCH, EMAIL_BREACH_CONSENT, EMAIL_BREACH_SETTING, HIBP_BREACHED_ACCOUNT_ENDPOINT,
  breachedAccountUrl, checkEmailBreaches, collectEmailAccounts, emailBreachStopMessage, emailBreachWatchFromSettings,
  emailBreachWatchSettings, fetchHibpTransport, maskApiKey, parseBreachedAccount, retryAfterSeconds,
} from './emailBreaches'

// These tests call the real Have I Been Pwned API. HIBP documents test accounts on its own test domain and
// test keys (any value in the key format, e.g. 32 zeros) that only answer for that domain. No address from
// a real vault is sent. Addresses are put together at run time so no address is written in the source.
const TEST_DOMAIN = 'hibp-integration-tests.com'
const testAccount = (local: string) => [local, TEST_DOMAIN].join('@')
const testHibpKey = '0'.repeat(32)
const malformedHibpKey = 'z'.repeat(8)
const noKey = String()
const noWait = async () => undefined

const entry = (id: string, values: Partial<Record<'username' | 'email' | 'server-username', string>>, extra: Partial<VaultEntry> = {}): VaultEntry => ({
  id, parentId: null, kind: 'login', title: id, description: '', environment: 'cloud', ownerLabel: '', url: '',
  fields: Object.entries(values).map(([purpose, value]) => ({ id: `${id}-${purpose}`, label: purpose, purpose: purpose as 'username', value, sensitive: false, autofill: true })),
  tags: [], favorite: false, updatedAt: '2026-11-01T00:00:00.000Z', space: 'personal', ...extra,
})

describe('the setting in the encrypted personal settings', () => {
  it('is off with no key and nothing left out until the person turns it on', () => {
    expect(DEFAULT_EMAIL_BREACH_WATCH).toEqual({ enabled: false, apiKey: noKey, excluded: [] })
    expect(emailBreachWatchFromSettings(undefined)).toEqual(DEFAULT_EMAIL_BREACH_WATCH)
    expect(emailBreachWatchFromSettings({ [EMAIL_BREACH_SETTING]: 'on' })).toEqual(DEFAULT_EMAIL_BREACH_WATCH)
  })

  it('reads back what was saved, and drops values of the wrong shape', () => {
    const watch = { enabled: true, apiKey: testHibpKey, excluded: [testAccount('opt-out')] }
    expect(emailBreachWatchFromSettings(emailBreachWatchSettings(watch))).toEqual(watch)
    expect(emailBreachWatchFromSettings({ [EMAIL_BREACH_SETTING]: { enabled: 'yes', apiKey: 5, excluded: [3, testAccount('a')] } }))
      .toEqual({ enabled: false, apiKey: noKey, excluded: [testAccount('a')] })
  })

  it('shows the key hidden except its last four characters', () => {
    expect(maskApiKey('')).toBe('')
    expect(maskApiKey('abcd1234efgh5678')).toBe('••••••••5678')
    expect(maskApiKey('abc')).toBe('••••')
  })

  it('says before turning on that the address itself goes to Have I Been Pwned', () => {
    expect(EMAIL_BREACH_CONSENT).toContain('メールアドレスそのもの')
    expect(EMAIL_BREACH_CONSENT).toContain('Have I Been Pwned')
  })
})

describe('collecting the addresses to look up', () => {
  it('takes address-shaped user names and e-mail fields once each, and lists the items that use them', () => {
    const first = testAccount('account-exists')
    const accounts = collectEmailAccounts([
      entry('a', { username: first }),
      entry('b', { email: ` ${first.toUpperCase()} ` }),
      entry('c', { username: 'plain-user-name', email: testAccount('opt-out') }),
      entry('d', { 'server-username': testAccount('multiple-breaches') }, { kind: 'server' }),
      entry('e', { username: testAccount('archived') }, { archived: true }),
      entry('f', { username: 'not@an address' }),
    ])
    expect(accounts.map(account => account.address)).toEqual([first, testAccount('multiple-breaches'), testAccount('opt-out')])
    expect(accounts[0].entries.map(item => item.id)).toEqual(['a', 'b'])
    expect(accounts[0].entries[0].path).toContain('a')
  })
})

describe('the request', () => {
  it('asks only Have I Been Pwned for the full breach model of one address', () => {
    expect(HIBP_BREACHED_ACCOUNT_ENDPOINT).toBe('https://haveibeenpwned.com/api/v3/breachedaccount/')
    expect(breachedAccountUrl(testAccount('account-exists')))
      .toBe(`https://haveibeenpwned.com/api/v3/breachedaccount/account-exists%40${TEST_DOMAIN}?truncateResponse=false`)
  })

  it('reads retry-after as whole seconds and falls back when it is missing or broken', () => {
    expect(retryAfterSeconds('2')).toBe(2)
    expect(retryAfterSeconds(null)).toBe(2)
    expect(retryAfterSeconds('soon')).toBe(2)
    expect(retryAfterSeconds('9999')).toBe(60)
  })

  it('keeps name, title, domain, date and the kinds of data from the answer', () => {
    expect(parseBreachedAccount('[{"Name":"X","Title":"X 社","Domain":"x.test","BreachDate":"2020-01-02","DataClasses":["Email addresses","Passwords"],"Other":1}]'))
      .toEqual([{ name: 'X', title: 'X 社', domain: 'x.test', breachDate: '2020-01-02', dataClasses: ['Email addresses', 'Passwords'] }])
    expect(parseBreachedAccount('not json')).toEqual([])
  })
})

describe('asking the real Have I Been Pwned API with its documented test accounts and test key', () => {
  it('finds the breach of the test account that has one (Adobe, 2013-10-04, with the kinds of data)', async () => {
    const report = await checkEmailBreaches([testAccount('account-exists')], testHibpKey, { transport: fetchHibpTransport, sleep: noWait })
    expect(report.stopped).toBeNull()
    expect(report.results).toHaveLength(1)
    const [result] = report.results
    expect(result.state).toBe('breached')
    const adobe = result.state === 'breached' ? result.breaches.find(breach => breach.name === 'Adobe') : undefined
    expect(adobe).toMatchObject({ domain: 'adobe.com', breachDate: '2013-10-04' })
    expect(adobe?.dataClasses).toContain('Passwords')
  }, 30_000)

  it('reports a clean address when HIBP answers 404, and goes on to the next one', async () => {
    const report = await checkEmailBreaches([testAccount('not-active-breach'), testAccount('multiple-breaches')], testHibpKey, { transport: fetchHibpTransport, sleep: noWait })
    expect(report.stopped).toBeNull()
    expect(report.results.map(result => result.state)).toEqual(['clean', 'breached'])
    const multiple = report.results[1]
    expect(multiple.state === 'breached' ? multiple.breaches.length : 0).toBe(3)
  }, 30_000)

  it('stops at a wrong key with the reason, and lists every address it did not check', async () => {
    const accounts = [testAccount('account-exists'), testAccount('multiple-breaches')]
    const report = await checkEmailBreaches(accounts, malformedHibpKey, { transport: fetchHibpTransport, sleep: noWait })
    expect(report.stopped).toBe('unauthorized')
    expect(report.results).toEqual([])
    expect(report.unchecked).toEqual(accounts)
    expect(emailBreachStopMessage('unauthorized')).toContain('API キー')
  }, 30_000)

  it('is refused with 401 when no key is sent at all', async () => {
    const reply = await fetchHibpTransport(testAccount('account-exists'), '')
    expect(reply.status).toBe(401)
  }, 30_000)
})

describe('messages that never leave the result silently empty', () => {
  it('has its own sentence for a wrong key, the rate limit, no connection and any other answer', () => {
    const messages = (['unauthorized', 'rate-limited', 'network', 'forbidden', 'error'] as const).map(stop => emailBreachStopMessage(stop))
    expect(new Set(messages).size).toBe(5)
    expect(emailBreachStopMessage('rate-limited')).toContain('回数')
    expect(emailBreachStopMessage('network')).toContain('回線')
  })
})

describe('where the setting lives and how the desktop app sends the request', () => {
  it('the app saves the setting in the encrypted personal settings, never in localStorage', () => {
    const app = readFileSync(new URL('../../App.tsx', import.meta.url), 'utf8')
    expect(app).toMatch(/readLocalEmailBreachWatch\(/)
    expect(app).toMatch(/saveLocalEmailBreachWatch\(/)
    expect(app).not.toMatch(/localStorage[^\n]*(hibp|emailBreach)/iu)
  })

  it('the desktop app sends it from Rust to the fixed HIBP address with the key and user-agent headers', () => {
    const rust = readFileSync(new URL('../../../src-tauri/src/hibp_account.rs', import.meta.url), 'utf8')
    const lib = readFileSync(new URL('../../../src-tauri/src/lib.rs', import.meta.url), 'utf8')
    expect(rust).toContain('https://haveibeenpwned.com/api/v3/breachedaccount/')
    expect(rust).toContain('truncateResponse=false')
    expect(rust).toMatch(/"hibp-api-key"/)
    expect(rust).toMatch(/"User-Agent"/)
    expect(lib).toContain('hibp_account::hibp_breached_account')
  })
})
