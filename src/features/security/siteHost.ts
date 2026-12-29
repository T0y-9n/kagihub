// Host matching shared by the checks that compare the vault sites with a public list on this device.

/** Lower-case host of an http(s) address, or null when there is none. */
export function hostOf(url: string): string | null {
  try {
    const parsed = new URL(url)
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.hostname.toLowerCase().replace(/\.$/u, '') : null
  } catch {
    return null
  }
}

/** true when the host is the domain or one of its subdomains ("gist.github.com" for "github.com", not "notgithub.com"). */
export function hostIsUnder(host: string, domain: string): boolean {
  return host === domain || host.endsWith('.' + domain)
}
