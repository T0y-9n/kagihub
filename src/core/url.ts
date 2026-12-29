import type { UrlMatchMode, UrlRule } from './types'
import { hostsAreEquivalent, ruleAllowsEquivalence, type EquivalentDomainGroups } from './equivalentDomains'

export class UnsafeUrlError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'UnsafeUrlError'
  }
}

export function normalizeUrl(input: string): string {
  let parsed: URL
  try {
    parsed = new URL(input)
  } catch {
    throw new UnsafeUrlError('URL is invalid')
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new UnsafeUrlError('Only HTTP and HTTPS URLs are supported')
  }
  if (parsed.username !== '' || parsed.password !== '') throw new UnsafeUrlError('Credentials in URLs are not allowed')
  parsed.hostname = parsed.hostname.toLowerCase()
  if ((parsed.protocol === 'https:' && parsed.port === '443') || (parsed.protocol === 'http:' && parsed.port === '80')) {
    parsed.port = ''
  }
  parsed.hash = ''
  return parsed.toString()
}

export interface UrlMatchResult {
  rule: UrlRule
  mode: UrlMatchMode
  score: number
  normalizedRuleUrl: string
  normalizedCandidateUrl: string
  /** Set when the rule matched only because the two hosts are equivalent domains (equivalentDomains.ts). */
  equivalent?: true
}

export interface UrlMatchOptions {
  /** Groups of domains treated as one site; host and subdomain rules also match on the other domains. */
  equivalentDomains?: EquivalentDomainGroups
}

// Below every ordinary match, so a rule for the page's own host always ranks first.
const EQUIVALENT_SCORE = 500_000

const MODE_SCORE: Readonly<Record<UrlMatchMode, number>> = {
  exact: 4_000_000,
  host: 3_000_000,
  subdomain: 2_000_000,
  'path-prefix': 1_000_000,
}

function portsMatch(left: URL, right: URL): boolean {
  return left.port === right.port
}

function normalizedPath(pathname: string): string {
  if (pathname === '/') return '/'
  return pathname.endsWith('/') ? pathname.slice(0, -1) : pathname
}

export function scoreUrlRule(rule: UrlRule, candidateUrl: string, options: UrlMatchOptions = {}): UrlMatchResult | null {
  const normalizedRuleUrl = normalizeUrl(rule.url)
  const normalizedCandidateUrl = normalizeUrl(candidateUrl)
  const expected = new URL(normalizedRuleUrl)
  const candidate = new URL(normalizedCandidateUrl)
  const sameHost = expected.hostname === candidate.hostname && portsMatch(expected, candidate)
  let matches = false
  let specificity = 0

  switch (rule.mode) {
    case 'exact':
      matches = normalizedRuleUrl === normalizedCandidateUrl
      specificity = normalizedRuleUrl.length
      break
    case 'host':
      matches = sameHost
      specificity = expected.hostname.length + (expected.port === '' ? 0 : 100)
      break
    case 'subdomain':
      matches = portsMatch(expected, candidate) && candidate.hostname.endsWith(`.${expected.hostname}`)
      specificity = expected.hostname.length
      break
    case 'path-prefix': {
      const expectedPath = normalizedPath(expected.pathname)
      const candidatePath = normalizedPath(candidate.pathname)
      matches = expected.origin === candidate.origin &&
        (expectedPath === '/' || candidatePath === expectedPath || candidatePath.startsWith(`${expectedPath}/`))
      specificity = expectedPath.length
      break
    }
  }

  // A login saved for an encrypted page must not be offered on the unencrypted one.
  if (expected.protocol === 'https:' && candidate.protocol === 'http:') return null
  if (matches) return { rule, mode: rule.mode, score: MODE_SCORE[rule.mode] + specificity, normalizedRuleUrl, normalizedCandidateUrl }
  // Equivalent domains: same scheme and port, never for exact or path-prefix rules.
  if (options.equivalentDomains && ruleAllowsEquivalence(rule) && expected.protocol === candidate.protocol &&
    portsMatch(expected, candidate) && hostsAreEquivalent(expected.hostname, candidate.hostname, options.equivalentDomains)) {
    return { rule, mode: rule.mode, score: EQUIVALENT_SCORE + expected.hostname.length, normalizedRuleUrl, normalizedCandidateUrl, equivalent: true }
  }
  return null
}

export function rankUrlRules(rules: readonly UrlRule[], candidateUrl: string, options: UrlMatchOptions = {}): UrlMatchResult[] {
  return rules
    .map((rule) => scoreUrlRule(rule, candidateUrl, options))
    .filter((result): result is UrlMatchResult => result !== null)
    .sort((left, right) => right.score - left.score || left.rule.id.localeCompare(right.rule.id))
}
