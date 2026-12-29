import { createHash } from 'node:crypto'
import { mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { decodeBrokerToken, loadConfig, tokenMatches } from '../src/config.js'

const TOKEN = Buffer.alloc(32, 7).toString('base64url')

describe('broker configuration', () => {
  it('does not expose malformed deployment settings in the error', () => {
    expect(() => loadConfig({
      KV_BROKER_TOKEN: TOKEN,
      KV_SERVER_INSTALL_IDENTITIES: 'test-key-path-is-not-json',
    })).toThrow(/^KV_SERVER_INSTALL_IDENTITIES is invalid$/)
  })

  it('requires a canonical 32-byte Base64URL token', () => {
    expect(decodeBrokerToken(TOKEN)).toHaveLength(32)
    expect(() => decodeBrokerToken(undefined)).toThrow(/KV_BROKER_TOKEN/)
    expect(() => decodeBrokerToken(Buffer.alloc(31).toString('base64url'))).toThrow(/KV_BROKER_TOKEN/)
    expect(() => decodeBrokerToken(`${TOKEN}=`)).toThrow(/KV_BROKER_TOKEN/)
  })

  it('compares bearer tokens without accepting malformed encodings', () => {
    const decoded = decodeBrokerToken(TOKEN)
    expect(tokenMatches(decoded, TOKEN)).toBe(true)
    expect(tokenMatches(decoded, Buffer.alloc(32, 8).toString('base64url'))).toBe(false)
    expect(tokenMatches(decoded, `${TOKEN}=`)).toBe(false)
  })

  it('uses a loopback bridge port and validates an optional extension origin', () => {
    expect(loadConfig({ KV_BROKER_TOKEN: TOKEN }).port).toBe(7341)
    expect(loadConfig({
      KV_BROKER_TOKEN: TOKEN,
      KV_BROKER_PORT: '8123',
      KV_BROKER_EXTENSION_ORIGIN: `chrome-extension://${'a'.repeat(32)}`,
    }).extensionOrigin).toBe(`chrome-extension://${'a'.repeat(32)}`)
    expect(() => loadConfig({ KV_BROKER_TOKEN: TOKEN, KV_BROKER_EXTENSION_ORIGIN: 'https://example.com' })).toThrow()
  })

  it('requires package and release identity together', () => {
    expect(() => loadConfig({ KV_BROKER_TOKEN: TOKEN, KV_BROKER_PACKAGE_ID: 'a'.repeat(64) })).toThrow()
    expect(loadConfig({ KV_BROKER_TOKEN: TOKEN, KV_BROKER_PACKAGE_ID: 'a'.repeat(64), KV_BROKER_RELEASE_PATH: 'C:\\release' }))
      .toMatchObject({ packageId: 'a'.repeat(64), releasePath: 'C:\\release' })
  })

  it('binds the atomic replace helper to an absolute package path and full hash', async () => {
    const root = join(tmpdir(), `kv-config-${process.pid}-${Date.now()}`)
    const release = join(root, 'release')
    const helper = join(release, 'windows', 'key-vault-atomic-replace.exe')
    await mkdir(join(release, 'windows'), { recursive: true })
    await writeFile(helper, 'trusted-helper')
    const sha256 = createHash('sha256').update('trusted-helper').digest('hex')
    try {
      expect(loadConfig({
        KV_BROKER_TOKEN: TOKEN,
        KV_BROKER_PACKAGE_ID: 'a'.repeat(64),
        KV_BROKER_RELEASE_PATH: release,
        KV_BROKER_ATOMIC_REPLACE_PATH: helper,
        KV_BROKER_ATOMIC_REPLACE_SHA256: sha256,
      }).atomicReplaceHelper).toEqual({ path: helper, sha256 })
      expect(() => loadConfig({
        KV_BROKER_TOKEN: TOKEN,
        KV_BROKER_PACKAGE_ID: 'a'.repeat(64),
        KV_BROKER_RELEASE_PATH: release,
        KV_BROKER_ATOMIC_REPLACE_PATH: 'key-vault-atomic-replace.exe',
        KV_BROKER_ATOMIC_REPLACE_SHA256: sha256,
      })).toThrow(/absolute/u)
      expect(() => loadConfig({
        KV_BROKER_TOKEN: TOKEN,
        KV_BROKER_PACKAGE_ID: 'a'.repeat(64),
        KV_BROKER_RELEASE_PATH: release,
        KV_BROKER_ATOMIC_REPLACE_PATH: helper,
        KV_BROKER_ATOMIC_REPLACE_SHA256: 'b'.repeat(64),
      })).toThrow(/SHA-256/u)
    } finally {
      await rm(root, { recursive: true, force: true })
    }
  })

  it('accepts the Tauri-installed helper beside the desktop executable', async () => {
    const release = join(tmpdir(), `kv-tauri-config-${process.pid}-${Date.now()}`)
    const helper = join(release, 'key-vault-atomic-replace.exe')
    await mkdir(release, { recursive: true })
    await writeFile(helper, 'tauri-helper')
    const sha256 = createHash('sha256').update('tauri-helper').digest('hex')
    try {
      expect(loadConfig({
        KV_BROKER_TOKEN: TOKEN,
        KV_BROKER_PACKAGE_ID: 'b'.repeat(64),
        KV_BROKER_RELEASE_PATH: release,
        KV_BROKER_ATOMIC_REPLACE_PATH: helper,
        KV_BROKER_ATOMIC_REPLACE_SHA256: sha256,
      }).atomicReplaceHelper).toEqual({ path: helper, sha256 })
    } finally {
      await rm(release, { recursive: true, force: true })
    }
  })

  it('removes the raw token from the process environment before reports can capture it', () => {
    process.env.KV_BROKER_TOKEN = TOKEN
    const loaded = loadConfig()
    expect(loaded.token.toString('base64url')).toBe(TOKEN)
    expect(process.env.KV_BROKER_TOKEN).toBeUndefined()
    expect(JSON.stringify(process.report?.getReport() ?? {})).not.toContain(TOKEN)
    expect(JSON.stringify(process.report?.getReport() ?? {})).not.toContain('KV_BROKER_TOKEN')
  })
})
