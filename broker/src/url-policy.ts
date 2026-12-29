export class UrlPolicyError extends Error {
  constructor(message = 'Origin is not allowed') {
    super(message)
    this.name = 'UrlPolicyError'
  }
}

export function hasAsciiControlCharacter(value: string): boolean {
  return [...value].some((character) => {
    const code = character.codePointAt(0)!
    return code < 0x20 || code === 0x7f
  })
}

function ipv4Parts(hostname: string): number[] | null {
  const parts = hostname.split('.')
  if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/u.test(part))) return null
  const values = parts.map(Number)
  return values.every((value) => value >= 0 && value <= 255) ? values : null
}

export function isAllowedLanHttpHostname(hostnameValue: string): boolean {
  const hostname = hostnameValue.toLowerCase()
  const ipv4 = ipv4Parts(hostname)
  const rfc1918 = Boolean(ipv4 && (ipv4[0] === 10 || (ipv4[0] === 172 && ipv4[1]! >= 16 && ipv4[1]! <= 31) || (ipv4[0] === 192 && ipv4[1] === 168)))
  const loopback = hostname === 'localhost' || hostname === '[::1]' || Boolean(ipv4 && ipv4[0] === 127)
  const localName = hostname.endsWith('.local') && hostname.length > '.local'.length
  const singleLabel = !hostname.includes('.') && !hostname.includes(':') && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/iu.test(hostname)
  return rfc1918 || loopback || localName || singleLabel
}

export function normalizeAutofillOrigin(input: string): string {
  let parsed: URL
  try {
    parsed = new URL(input)
  } catch {
    throw new UrlPolicyError()
  }
  if (!['https:', 'http:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new UrlPolicyError()
  if (parsed.protocol === 'http:' && !isAllowedLanHttpHostname(parsed.hostname)) throw new UrlPolicyError()
  if (parsed.pathname !== '/' || parsed.search || parsed.hash) throw new UrlPolicyError()
  parsed.hostname = parsed.hostname.toLowerCase()
  if ((parsed.protocol === 'https:' && parsed.port === '443') || (parsed.protocol === 'http:' && parsed.port === '80')) parsed.port = ''
  return parsed.origin
}

export function normalizeBrowserLoginUrl(input: string): string {
  if (input !== input.trim() || hasAsciiControlCharacter(input)) throw new UrlPolicyError()
  let parsed: URL
  try {
    parsed = new URL(input)
  } catch {
    throw new UrlPolicyError()
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) throw new UrlPolicyError()
  parsed.hostname = parsed.hostname.toLowerCase()
  if (parsed.port === '443') parsed.port = ''
  return parsed.toString()
}
