import { bcryptPbkdf } from './bcryptPbkdf'
import { t } from '../../i18n/translate.ts'

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })
const MAGIC = encoder.encode('openssh-key-v1\0')
const MAX_FIELD = 4 * 1024 * 1024

export interface SshKeyMaterial {
  privateKey: string
  publicKey: string
  publicBlob: Uint8Array
  fingerprint: string
  keyType: string
  comment: string
  canSign: boolean
}

class Reader {
  private offset = 0
  private readonly bytes: Uint8Array
  constructor(bytes: Uint8Array) { this.bytes = bytes }
  remaining(): number { return this.bytes.length - this.offset }
  take(length: number): Uint8Array {
    if (!Number.isSafeInteger(length) || length < 0 || length > MAX_FIELD || length > this.remaining()) throw new Error(t('OpenSSH の鍵が途中で切れています。'))
    const value = this.bytes.slice(this.offset, this.offset + length)
    this.offset += length
    return value
  }
  uint32(): number { return new DataView(this.take(4).buffer).getUint32(0) }
  string(): Uint8Array { return this.take(this.uint32()) }
  text(): string { return decoder.decode(this.string()) }
}

class Writer {
  private readonly chunks: Uint8Array[] = []
  raw(value: Uint8Array): this { this.chunks.push(value); return this }
  uint32(value: number): this {
    const bytes = new Uint8Array(4)
    new DataView(bytes.buffer).setUint32(0, value)
    return this.raw(bytes)
  }
  string(value: Uint8Array | string): this {
    const bytes = typeof value === 'string' ? encoder.encode(value) : value
    return this.uint32(bytes.length).raw(bytes)
  }
  bytes(): Uint8Array {
    const output = new Uint8Array(this.chunks.reduce((sum, chunk) => sum + chunk.length, 0))
    let offset = 0
    for (const chunk of this.chunks) { output.set(chunk, offset); offset += chunk.length }
    return output
  }
}

function base64(bytes: Uint8Array): string {
  let binary = ''
  for (let offset = 0; offset < bytes.length; offset += 0x8000) binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000))
  return btoa(binary)
}

function decodeBase64(value: string): Uint8Array {
  try { return Uint8Array.from(atob(value), char => char.charCodeAt(0)) }
  catch { throw new Error(t('OpenSSH の鍵の base64 が不正です。')) }
}

function pem(bytes: Uint8Array): string {
  const body = base64(bytes).match(/.{1,70}/g)?.join('\n') ?? ''
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${body}\n-----END OPENSSH PRIVATE KEY-----\n`
}

function pemBytes(text: string): Uint8Array {
  const match = text.trim().match(/^-----BEGIN OPENSSH PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+)-----END OPENSSH PRIVATE KEY-----$/)
  if (!match) throw new Error(t('OpenSSH 形式の秘密鍵を入れてください。'))
  const bytes = decodeBase64(match[1]!.replace(/\s/g, ''))
  if (bytes.length > MAX_FIELD) throw new Error(t('OpenSSH の鍵が大きすぎます。'))
  return bytes
}

function publicBlob(keyType: string, publicBytes: Uint8Array): Uint8Array {
  return new Writer().string(keyType).string(publicBytes).bytes()
}

async function fingerprint(blob: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', blob as BufferSource))
  return `SHA256:${base64(digest).replace(/=+$/, '')}`
}

function publicLine(keyType: string, blob: Uint8Array, comment: string): string {
  return `${keyType} ${base64(blob)}${comment ? ` ${comment}` : ''}`
}

function privateBlock(publicBytes: Uint8Array, seed: Uint8Array, comment: string): Uint8Array {
  const check = crypto.getRandomValues(new Uint32Array(1))[0]!
  const privateBytes = new Uint8Array(64)
  privateBytes.set(seed); privateBytes.set(publicBytes, 32)
  const unpadded = new Writer().uint32(check).uint32(check).string('ssh-ed25519').string(publicBytes).string(privateBytes).string(comment).bytes()
  const padding = Uint8Array.from({ length: 8 - (unpadded.length % 8 || 8) || 8 }, (_, index) => index + 1)
  return new Writer().raw(unpadded).raw(padding).bytes()
}

function encodeEd25519(publicBytes: Uint8Array, seed: Uint8Array, comment: string): string {
  const blob = publicBlob('ssh-ed25519', publicBytes)
  return pem(new Writer().raw(MAGIC).string('none').string('none').string(new Uint8Array()).uint32(1).string(blob)
    .string(privateBlock(publicBytes, seed, comment)).bytes())
}

function parseOuter(text: string): { cipher: string; kdf: string; options: Uint8Array; publicBlob: Uint8Array; encrypted: Uint8Array } {
  const reader = new Reader(pemBytes(text))
  const magic = reader.take(MAGIC.length)
  if (!magic.every((byte, index) => byte === MAGIC[index])) throw new Error(t('OpenSSH の秘密鍵ではありません。'))
  const cipher = reader.text(), kdf = reader.text(), options = reader.string()
  if (reader.uint32() !== 1) throw new Error(t('複数の鍵を含む OpenSSH ファイルには対応していません。'))
  const blob = reader.string(), encrypted = reader.string()
  // AES-GCM and ChaCha20 keys end with an authentication tag; decryptPrivate refuses those ciphers by name.
  if (reader.remaining() && (cipher === 'none' || cipher === 'aes256-ctr')) throw new Error(t('OpenSSH の鍵の末尾に余分なデータがあります。'))
  return { cipher, kdf, options, publicBlob: blob, encrypted }
}

function publicType(blob: Uint8Array): string { return new Reader(blob).text() }

async function decryptPrivate(cipher: string, kdf: string, options: Uint8Array, encrypted: Uint8Array, phrase: string): Promise<Uint8Array> {
  if (cipher === 'none' && kdf === 'none') return encrypted
  if (cipher !== 'aes256-ctr' || kdf !== 'bcrypt') throw new Error(t('この暗号方式（{cipher}）の OpenSSH 鍵は読めません。鍵の控えを取ってから、ssh-keygen -p -Z aes256-ctr -f <鍵のファイル> でパスフレーズを掛け直すと取り込めます。', { cipher }))
  if (!phrase) throw new Error(t('この鍵のパスフレーズを入力してください。'))
  const optionReader = new Reader(options)
  const salt = optionReader.string(), rounds = optionReader.uint32()
  if (optionReader.remaining()) throw new Error(t('OpenSSH の暗号設定が不正です。'))
  const derived = await bcryptPbkdf(encoder.encode(phrase), salt, rounds, 48)
  try {
    const key = await crypto.subtle.importKey('raw', derived.slice(0, 32), { name: 'AES-CTR' }, false, ['decrypt'])
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CTR', counter: derived.slice(32) as BufferSource, length: 128 }, key, encrypted as BufferSource))
  } catch { throw new Error(t('OpenSSH の鍵を復号できませんでした。')) }
}

function parsePrivate(block: Uint8Array): { type: string; publicBlob: Uint8Array; publicBytes?: Uint8Array; seed?: Uint8Array; comment: string } {
  const reader = new Reader(block)
  if (reader.uint32() !== reader.uint32()) throw new Error(t('パスフレーズが違うか、OpenSSH の鍵が壊れています。'))
  const type = reader.text()
  let innerPublicBlob: Uint8Array, publicBytes: Uint8Array | undefined, seed: Uint8Array | undefined
  if (type === 'ssh-ed25519') {
    publicBytes = reader.string()
    const privateBytes = reader.string()
    if (publicBytes.length !== 32 || privateBytes.length !== 64 || !publicBytes.every((byte, index) => byte === privateBytes[index + 32])) throw new Error(t('Ed25519 鍵の内容が一致しません。'))
    seed = privateBytes.slice(0, 32)
    innerPublicBlob = publicBlob(type, publicBytes)
  } else if (type === 'ssh-rsa') {
    const modulus = reader.string(), exponent = reader.string()
    for (let index = 0; index < 4; index += 1) reader.string()
    innerPublicBlob = new Writer().string(type).string(exponent).string(modulus).bytes()
  } else if (type.startsWith('ecdsa-sha2-')) {
    const curve = reader.string(), publicPoint = reader.string()
    reader.string()
    innerPublicBlob = new Writer().string(type).string(curve).string(publicPoint).bytes()
  } else throw new Error(t('この種類（{type}）の OpenSSH 鍵は読めません。', { type }))
  const comment = reader.text()
  const padding = reader.take(reader.remaining())
  if (!padding.every((byte, index) => byte === index + 1)) throw new Error(t('OpenSSH の鍵の詰め物が不正です。'))
  return { type, publicBlob: innerPublicBlob, publicBytes, seed, comment }
}

function seedPkcs8(seed: Uint8Array): Uint8Array {
  const prefix = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20])
  return new Writer().raw(prefix).raw(seed).bytes()
}

export async function generateEd25519OpenSshKey(comment: string): Promise<SshKeyMaterial> {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as CryptoKeyPair
  const publicBytes = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))
  const seed = pkcs8.slice(-32), blob = publicBlob('ssh-ed25519', publicBytes)
  const cleanComment = comment.replace(/[\r\n]/g, ' ').trim()
  return { privateKey: encodeEd25519(publicBytes, seed, cleanComment), publicKey: publicLine('ssh-ed25519', blob, cleanComment), publicBlob: blob,
    fingerprint: await fingerprint(blob), keyType: 'ssh-ed25519', comment: cleanComment, canSign: true }
}

export async function importOpenSshPrivateKey(text: string, passphrase: string): Promise<SshKeyMaterial> {
  const outer = parseOuter(text), type = publicType(outer.publicBlob)
  const parsed = parsePrivate(await decryptPrivate(outer.cipher, outer.kdf, outer.options, outer.encrypted, passphrase))
  if (parsed.type !== type || parsed.publicBlob.length !== outer.publicBlob.length || !parsed.publicBlob.every((byte, index) => byte === outer.publicBlob[index])) {
    throw new Error(t('OpenSSH の公開鍵と秘密鍵が一致しません。'))
  }
  const privateKey = parsed.type === 'ssh-ed25519'
    ? encodeEd25519(parsed.publicBytes!, parsed.seed!, parsed.comment)
    : text
  return { privateKey, publicKey: publicLine(type, outer.publicBlob, parsed.comment), publicBlob: outer.publicBlob,
    fingerprint: await fingerprint(outer.publicBlob), keyType: type, comment: parsed.comment, canSign: type === 'ssh-ed25519' }
}

export function exportOpenSshPrivateKey(key: SshKeyMaterial): string {
  if (!key.canSign) throw new Error(t('この鍵は署名に使えません。'))
  return key.privateKey
}

export async function signSshData(key: SshKeyMaterial, data: Uint8Array): Promise<Uint8Array> {
  if (!key.canSign) throw new Error(t('この鍵は署名に使えません。'))
  const parsed = parsePrivate(parseOuter(key.privateKey).encrypted)
  const cryptoKey = await crypto.subtle.importKey('pkcs8', seedPkcs8(parsed.seed!) as BufferSource, { name: 'Ed25519' }, false, ['sign'])
  const signature = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, cryptoKey, data as BufferSource))
  return new Writer().string('ssh-ed25519').string(signature).bytes()
}
