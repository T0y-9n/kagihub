import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const projectFile = (path) => readFileSync(resolve(process.cwd(), path), 'utf8')

describe('public KagiHub surface', () => {
  it('refuses search indexing in both HTML and robots.txt', () => {
    expect(projectFile('index.html')).toContain('name="robots" content="noindex, nofollow, noarchive, nosnippet, noimageindex"')
    expect(projectFile('public/robots.txt')).toMatch(/^User-agent: \*\r?\nDisallow: \/\r?\n/u)
  })

  it('ships restrictive browser security headers', () => {
    const config = projectFile('public/.htaccess')
    expect(config).toContain('Content-Security-Policy')
    expect(config).toContain("default-src 'self'")
    // The leak check may reach only the Pwned Passwords range API, nothing else outside.
    expect(config).toContain("connect-src 'self' https://api.pwnedpasswords.com;")
    expect(config).toContain("frame-ancestors 'none'")
    expect(config).toContain("object-src 'none'")
    expect(config).toContain("script-src 'self' 'wasm-unsafe-eval'")
    expect(config).toContain('X-Frame-Options "DENY"')
    expect(config).toContain('Strict-Transport-Security "max-age=31536000"')
    expect(config).not.toContain('includeSubDomains')
  })
})
