import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { exportOpenSshPrivateKey, generateEd25519OpenSshKey, importOpenSshPrivateKey } from './opensshKey'

const SSH_KEYGEN = String.raw`C:\Windows\System32\OpenSSH\ssh-keygen.exe`
const temporary: string[] = []

function workspace(): string {
  const path = mkdtempSync(join(tmpdir(), 'kv-ssh-'))
  temporary.push(path)
  return path
}

function keygen(args: string[]): string {
  return execFileSync(SSH_KEYGEN, args, { encoding: 'utf8', windowsHide: true }).trim()
}

function securePrivateFile(path: string): void {
  execFileSync('C:\\Windows\\System32\\icacls.exe', [path, '/inheritance:r', '/grant:r', `${process.env.USERNAME}:F`], { stdio: 'ignore', windowsHide: true })
}

function withOuterPublicBlob(privateKey: string, publicBlob: Uint8Array): string {
  const body = privateKey.replace(/-----[^-]+-----/g, '').replace(/\s/g, '')
  const bytes = Buffer.from(body, 'base64')
  let offset = Buffer.byteLength('openssh-key-v1\0')
  const skipString = () => {
    const length = bytes.readUInt32BE(offset)
    offset += 4 + length
  }
  skipString(); skipString(); skipString()
  offset += 4
  const publicLengthOffset = offset
  const oldLength = bytes.readUInt32BE(offset)
  offset += 4
  const replaced = Buffer.concat([
    bytes.subarray(0, publicLengthOffset),
    Buffer.from([(publicBlob.length >>> 24) & 255, (publicBlob.length >>> 16) & 255, (publicBlob.length >>> 8) & 255, publicBlob.length & 255]),
    publicBlob,
    bytes.subarray(offset + oldLength),
  ])
  const encoded = replaced.toString('base64').match(/.{1,70}/g)?.join('\n') ?? ''
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${encoded}\n-----END OPENSSH PRIVATE KEY-----\n`
}

afterEach(() => {
  while (temporary.length) rmSync(temporary.pop()!, { recursive: true, force: true })
})

describe('OpenSSH Ed25519 keys', () => {
  it('generates a private key that ssh-keygen reads as the same public key and fingerprint', async () => {
    const generated = await generateEd25519OpenSshKey('KagiHub test')
    const dir = workspace()
    const privatePath = join(dir, 'id_ed25519')
    const publicPath = `${privatePath}.pub`
    writeFileSync(privatePath, generated.privateKey, { mode: 0o600 })
    securePrivateFile(privatePath)
    writeFileSync(publicPath, `${generated.publicKey}\n`)

    expect(keygen(['-y', '-f', privatePath]).split(' ').slice(0, 2).join(' ')).toBe(generated.publicKey.split(' ').slice(0, 2).join(' '))
    expect(keygen(['-l', '-f', publicPath])).toContain(generated.fingerprint)
    expect((await importOpenSshPrivateKey(generated.privateKey, '')).publicKey).toBe(generated.publicKey)
  })

  it('tells how to change a cipher it cannot read, and reads the key after that', async () => {
    // AES-GCM keys carry an authentication tag after the key data. OpenSSH lists its own name for the cipher.
    const gcm = execFileSync(SSH_KEYGEN.replace('ssh-keygen', 'ssh'), ['-Q', 'cipher'], { encoding: 'utf8', windowsHide: true }).split('\n').map((name) => name.trim()).find((name) => name.startsWith('aes256-gcm'))!
    const source = join(workspace(), 'gcm_ed25519')
    const phrase = `kv-${crypto.randomUUID()}`
    keygen(['-q', '-t', 'ed25519', '-Z', gcm, '-N', phrase, '-C', 'gcm test', '-f', source])
    await expect(importOpenSshPrivateKey(readFileSync(source, 'utf8'), phrase)).rejects.toThrow('ssh-keygen -p -Z aes256-ctr')
    keygen(['-p', '-Z', 'aes256-ctr', '-P', phrase, '-N', phrase, '-f', source])
    expect((await importOpenSshPrivateKey(readFileSync(source, 'utf8'), phrase)).keyType).toBe('ssh-ed25519')
  }, 30_000)

  it('imports an encrypted ssh-keygen key and exports the same key without a passphrase', async () => {
    const dir = workspace()
    const source = join(dir, 'encrypted_ed25519')
    const exported = join(dir, 'exported_ed25519')
    const phrase = `kv-${crypto.randomUUID()}`
    keygen(['-q', '-t', 'ed25519', '-N', phrase, '-C', 'encrypted test', '-f', source])
    const expected = keygen(['-y', '-P', phrase, '-f', source])

    const imported = await importOpenSshPrivateKey(readFileSync(source, 'utf8'), phrase)
    writeFileSync(exported, exportOpenSshPrivateKey(imported), { mode: 0o600 })
    securePrivateFile(exported)

    expect(imported.canSign).toBe(true)
    expect(imported.keyType).toBe('ssh-ed25519')
    expect(keygen(['-y', '-f', exported]).split(' ').slice(0, 2).join(' ')).toBe(expected.split(' ').slice(0, 2).join(' '))
    expect(imported.publicKey.split(' ').slice(0, 2).join(' ')).toBe(expected.split(' ').slice(0, 2).join(' '))
  }, 30_000)

  it('rejects a wrong passphrase without returning partial key material', async () => {
    const dir = workspace()
    const source = join(dir, 'encrypted_ed25519')
    const phrase = `kv-${crypto.randomUUID()}`
    keygen(['-q', '-t', 'ed25519', '-N', phrase, '-f', source])

    await expect(importOpenSshPrivateKey(readFileSync(source, 'utf8'), `${phrase}-wrong`))
      .rejects.toThrow('パスフレーズ')
  }, 30_000)

  it('rejects a public key header that does not match the private key', async () => {
    const first = await generateEd25519OpenSshKey('first key')
    const second = await generateEd25519OpenSshKey('second key')

    await expect(importOpenSshPrivateKey(withOuterPublicBlob(first.privateKey, second.publicBlob), ''))
      .rejects.toThrow('公開鍵と秘密鍵')
  })
})

describe('other OpenSSH private keys', () => {
  it('imports RSA public metadata but marks it unavailable for signing', async () => {
    const dir = workspace()
    const source = join(dir, 'id_rsa')
    keygen(['-q', '-t', 'rsa', '-b', '2048', '-N', '', '-C', 'rsa test', '-f', source])

    const imported = await importOpenSshPrivateKey(readFileSync(source, 'utf8'), '')

    expect(imported.keyType).toBe('ssh-rsa')
    expect(imported.canSign).toBe(false)
    expect(imported.privateKey).toBe(readFileSync(source, 'utf8'))
    expect(imported.publicKey.split(' ').slice(0, 2).join(' ')).toBe(keygen(['-y', '-f', source]).split(' ').slice(0, 2).join(' '))
  }, 30_000)

  it('imports ECDSA public metadata but marks it unavailable for signing', async () => {
    const dir = workspace()
    const source = join(dir, 'id_ecdsa')
    keygen(['-q', '-t', 'ecdsa', '-b', '256', '-N', '', '-C', 'ecdsa test', '-f', source])

    const imported = await importOpenSshPrivateKey(readFileSync(source, 'utf8'), '')

    expect(imported.keyType).toBe('ecdsa-sha2-nistp256')
    expect(imported.canSign).toBe(false)
    expect(imported.publicKey.split(' ').slice(0, 2).join(' ')).toBe(keygen(['-y', '-f', source]).split(' ').slice(0, 2).join(' '))
  }, 30_000)
})
