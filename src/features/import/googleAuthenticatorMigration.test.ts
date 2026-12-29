import { describe, expect, it } from 'vitest'
import { decodeQrMatrix, encodeQr } from '../../core/qr'
import { generateTotp, parseOtpAuthUri } from '../../core/totp'
import { draftToEntry } from '../vault/entryDraft'
import { buildExtensionCredentials } from '../../integrations/browserExtension'
import {
  appendGoogleAuthenticatorMigration,
  applyGoogleAuthenticatorImportChoices,
  countGoogleAuthenticatorImportTargets,
  mergeGoogleAuthenticatorImportChoices,
  planGoogleAuthenticatorImport,
  readGoogleAuthenticatorMigrationUri,
} from './googleAuthenticatorMigration'

const textEncoder = new TextEncoder()

function concat(...parts: readonly Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0)
  const output = new Uint8Array(length)
  let offset = 0
  for (const part of parts) { output.set(part, offset); offset += part.length }
  return output
}

function encodeVarint(value: number | bigint): Uint8Array {
  let remaining = BigInt(value)
  const bytes: number[] = []
  do {
    const byte = Number(remaining & 0x7fn)
    remaining >>= 7n
    bytes.push(byte | (remaining > 0n ? 0x80 : 0))
  } while (remaining > 0n)
  return new Uint8Array(bytes)
}

function varintField(number: number, value: number | bigint): Uint8Array {
  return concat(encodeVarint(number << 3), encodeVarint(value))
}

function bytesField(number: number, value: Uint8Array): Uint8Array {
  return concat(encodeVarint((number << 3) | 2), encodeVarint(value.length), value)
}

function textField(number: number, value: string): Uint8Array {
  return bytesField(number, textEncoder.encode(value))
}

function otpParameters(secret: Uint8Array, name: string, issuer: string, algorithm: number, digits: number, type: number, counter = 0): Uint8Array {
  return concat(
    bytesField(1, secret), textField(2, name), textField(3, issuer),
    varintField(4, algorithm), varintField(5, digits), varintField(6, type), ...(counter > 0 ? [varintField(7, counter)] : []),
    varintField(12, 1),
  )
}

function migrationPayload(parameters: readonly Uint8Array[], batchSize: number, batchIndex: number, batchId: number): Uint8Array {
  return concat(
    ...parameters.map(value => bytesField(1, value)),
    varintField(2, 1), varintField(3, batchSize), ...(batchIndex > 0 ? [varintField(4, batchIndex)] : []), varintField(5, batchId),
    bytesField(11, textEncoder.encode('unknown-field')),
  )
}

function migrationUri(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return `otpauth-migration://offline?data=${encodeURIComponent(btoa(binary))}`
}

const sha1Secret = textEncoder.encode(['123456789', '012345678', '90'].join(''))
const sha256Secret = textEncoder.encode(['123456789', '012345678', '901234567', '89012'].join(''))
const sha512Secret = textEncoder.encode('a-real-sha512-seed-used-by-the-import-path-with-enough-bytes')

describe('Google Authenticator migration import', () => {
  it('reads real protobuf data through two QR matrices and preserves every supported OTP setting', async () => {
    const firstUri = migrationUri(migrationPayload([
      otpParameters(sha256Secret, 'operator-a', 'North', 2, 2, 2),
      otpParameters(sha1Secret, 'operator-b', 'Switch', 1, 1, 1, 7),
    ], 2, 0, 41))
    const secondUri = migrationUri(migrationPayload([
      otpParameters(sha512Secret, 'operator-c', 'Archive', 3, 1, 2),
    ], 2, 1, 41))

    const firstText = decodeQrMatrix(encodeQr(firstUri, { errorCorrection: 'M' }).modules).text
    const secondText = decodeQrMatrix(encodeQr(secondUri, { errorCorrection: 'M' }).modules).text
    const first = appendGoogleAuthenticatorMigration(null, firstText)
    expect([first.scanned, first.remaining, first.batchSize]).toEqual([1, 1, 2])
    expect(first.accounts).toHaveLength(2)

    const all = appendGoogleAuthenticatorMigration(first, secondText)
    expect([all.scanned, all.remaining, all.batchSize]).toEqual([2, 0, 2])
    expect(all.accounts.map(account => [account.issuer, account.account, account.digits, account.algorithm, account.type])).toEqual([
      ['North', 'operator-a', 8, 'SHA256', 'totp'],
      ['Switch', 'operator-b', 6, 'SHA1', 'hotp'],
      ['Archive', 'operator-c', 6, 'SHA512', 'totp'],
    ])
    expect(new URL(all.accounts[1]!.uri).searchParams.get('counter')).toBe('7')

    const generated = await generateTotp(parseOtpAuthUri(all.accounts[0]!.uri), 59_000)
    expect(generated.code).toBe('46119246')
  })

  it('proposes an existing login by issuer and account, then adds or creates selected entries', () => {
    const payload = readGoogleAuthenticatorMigrationUri(migrationUri(migrationPayload([
      otpParameters(sha256Secret, 'operator-a', 'North', 2, 2, 2),
      otpParameters(sha1Secret, 'operator-b', 'Switch', 1, 1, 1, 7),
    ], 1, 0, 52)))
    const existing = draftToEntry({
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: 'North', url: String(), username: 'operator-a',
      password: String(), description: String(), environment: 'other', ownerLabel: String(), tags: String(), favorite: false, space: 'personal',
    })

    const choices = planGoogleAuthenticatorImport(payload.accounts, [existing])
    expect([choices[0]!.targetEntryId, choices[0]!.included]).toEqual([existing.id, true])
    expect([choices[1]!.targetEntryId, choices[1]!.included, choices[1]!.space]).toEqual([undefined, true, 'personal'])

    const next = applyGoogleAuthenticatorImportChoices([existing], choices)
    expect(next).toHaveLength(2)
    expect(next[0]!.fields.filter(field => field.purpose === 'otp-secret')).toHaveLength(1)
    expect([next[1]!.kind, next[1]!.title, next[1]!.space]).toEqual(['login', 'Switch', 'personal'])
    const hotpField = next[1]!.fields.find(field => field.purpose === 'otp-secret')
    expect([hotpField?.label, hotpField?.value]).toEqual(['ワンタイムコード (HOTP)', payload.accounts[1]!.uri])

    const edited = draftToEntry({
      id: next[1]!.id, parentId: null, kind: 'login', title: 'Switch', url: String(), username: 'operator-b', password: String(),
      description: String(), environment: 'other', ownerLabel: String(), tags: String(), favorite: false, space: 'personal',
    }, next[1])
    expect(edited.fields.filter(field => field.purpose === 'otp-secret')).toEqual([hotpField])
  })

  it('replaces the single OTP slot only after the existing-item choice is selected', () => {
    const payload = readGoogleAuthenticatorMigrationUri(migrationUri(migrationPayload([
      otpParameters(sha256Secret, 'operator-a', 'North', 2, 2, 2),
    ], 1, 0, 53)))
    const existing = draftToEntry({
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: 'North', url: String(), username: 'operator-a', password: String(),
      totp: 'otpauth://totp/Legacy%3Aold?secret=JBSWY3DPEHPK3PXP&issuer=Legacy&algorithm=SHA1&digits=6&period=30',
      description: String(), environment: 'other', ownerLabel: String(), tags: String(), favorite: false, space: 'personal',
    })
    const choices = planGoogleAuthenticatorImport(payload.accounts, [existing])
    expect(choices[0]).toMatchObject({ targetEntryId: existing.id, targetMode: 'existing', replacesExistingOtp: true })

    const next = applyGoogleAuthenticatorImportChoices([existing], choices)
    const otpFields = next[0]!.fields.filter(field => field.purpose === 'otp-secret')
    expect(otpFields).toHaveLength(1)
    expect(otpFields[0]!.value).toBe(payload.accounts[0]!.uri)

    const edited = draftToEntry({
      id: next[0]!.id, parentId: null, kind: 'login', title: 'North', url: String(), username: 'operator-a', password: String(),
      description: String(), environment: 'other', ownerLabel: String(), tags: String(), favorite: false, space: 'personal',
    }, next[0])
    expect(edited.fields.filter(field => field.purpose === 'otp-secret').map(field => field.value)).toEqual([payload.accounts[0]!.uri])
  })

  it('keeps a new-login choice when the next QR page is appended and counts the selected targets', () => {
    const first = readGoogleAuthenticatorMigrationUri(migrationUri(migrationPayload([
      otpParameters(sha256Secret, 'operator-a', 'North', 2, 2, 2),
    ], 2, 0, 55)))
    const second = readGoogleAuthenticatorMigrationUri(migrationUri(migrationPayload([
      otpParameters(sha1Secret, 'operator-b', 'Switch', 1, 1, 2),
    ], 2, 1, 55)))
    const existing = draftToEntry({
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: 'North', url: 'https://north.test/login', username: 'operator-a',
      password: String(), totp: 'otpauth://totp/North%3Aoperator-a?secret=JBSWY3DPEHPK3PXP&issuer=North',
      description: String(), environment: 'other', ownerLabel: String(), tags: String(), favorite: false, space: 'personal',
    })
    const previous = planGoogleAuthenticatorImport(first.accounts, [existing]).map(choice => ({ ...choice, targetMode: 'new' as const }))
    const planned = planGoogleAuthenticatorImport([...first.accounts, ...second.accounts], [existing])
    const merged = mergeGoogleAuthenticatorImportChoices(planned, previous)
    expect(merged.map(choice => choice.targetMode)).toEqual(['new', 'new'])
    expect(countGoogleAuthenticatorImportTargets(merged)).toEqual({ existing: 0, created: 2 })
  })

  it('keeps an HOTP login usable by the browser extension without projecting HOTP as TOTP', () => {
    const payload = readGoogleAuthenticatorMigrationUri(migrationUri(migrationPayload([
      otpParameters(sha1Secret, 'operator-b', 'Switch', 1, 1, 1, 7),
    ], 1, 0, 56)))
    const [created] = applyGoogleAuthenticatorImportChoices([], planGoogleAuthenticatorImport(payload.accounts, []))
    const login = { ...created!, url: 'https://switch.test/login' }
    const [credential] = buildExtensionCredentials([login])
    expect([credential?.id, credential?.totp]).toEqual([login.id, ''])
  })

  it('rejects broken protobuf lengths and known fields with the wrong wire type', () => {
    const truncated = migrationUri(new Uint8Array([0x0a, 0x05, 0x08]))
    expect(() => readGoogleAuthenticatorMigrationUri(truncated)).toThrow(/長さ/u)

    const wrongWire = migrationUri(concat(varintField(1, 1), varintField(2, 1), varintField(3, 1), varintField(5, 60)))
    expect(() => readGoogleAuthenticatorMigrationUri(wrongWire)).toThrow(/protobuf種類/u)
  })

  it('rejects unknown protobuf groups nested beyond the managed limit', () => {
    let groups: Uint8Array = new Uint8Array()
    for (let index = 0; index < 65; index += 1) groups = concat(encodeVarint((15 << 3) | 3), groups, encodeVarint((15 << 3) | 4))
    const payload = concat(
      bytesField(1, otpParameters(sha1Secret, 'operator-a', 'North', 1, 1, 2)),
      varintField(2, 1), varintField(3, 1), varintField(5, 65), groups,
    )
    expect(() => readGoogleAuthenticatorMigrationUri(migrationUri(payload))).toThrow(/groupの入れ子/u)
  })

  it('rejects unsupported OTP enum values', () => {
    const unsupportedType = migrationUri(migrationPayload([
      otpParameters(sha1Secret, 'operator-a', 'North', 1, 1, 3),
    ], 1, 0, 61))
    expect(() => readGoogleAuthenticatorMigrationUri(unsupportedType)).toThrow(/種類/u)
  })

  it('rejects invalid batch metadata and a QR page read twice', () => {
    const badBatch = migrationUri(migrationPayload([
      otpParameters(sha1Secret, 'operator-a', 'North', 1, 1, 2),
    ], 1, 1, 62))
    expect(() => readGoogleAuthenticatorMigrationUri(badBatch)).toThrow(/分割/u)

    const good = migrationUri(migrationPayload([
      otpParameters(sha1Secret, 'operator-a', 'North', 1, 1, 2),
    ], 2, 0, 63))
    const once = appendGoogleAuthenticatorMigration(null, good)
    expect(() => appendGoogleAuthenticatorMigration(once, good)).toThrow(/すでに読み取り/u)
  })

  it('rejects an account count that could keep too much secret data in memory', () => {
    const parameters = Array.from({ length: 10_001 }, () => bytesField(1, new Uint8Array()))
    const oversized = migrationUri(concat(...parameters, varintField(2, 1), varintField(3, 1), varintField(5, 64)))
    expect(() => readGoogleAuthenticatorMigrationUri(oversized)).toThrow(/件数/u)
  })
})
