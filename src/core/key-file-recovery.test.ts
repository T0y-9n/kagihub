/// <reference types="node" />
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { deflateSync, inflateSync } from 'node:zlib'
import { describe, expect, it } from 'vitest'
import { decodeKeyFileRecovery, encodeKeyFileRecovery, generateKeyFile, readKeyFileSecret } from './key-file'
import { decodeQrImage, encodeQr, qrToGrayscale, type GrayscaleImage } from './qr'
import { crc32, fromCrockfordBase32, toCrockfordBase32 } from './encoding'

const outputDirectory = join(tmpdir(), 'key-vault-qr-test')
mkdirSync(outputDirectory, { recursive: true })

function pngChunk(type: string, body: Uint8Array): Uint8Array {
  const result = new Uint8Array(12 + body.length)
  new DataView(result.buffer).setUint32(0, body.length)
  result.set(new TextEncoder().encode(type), 4); result.set(body, 8)
  new DataView(result.buffer).setUint32(8 + body.length, crc32(result.subarray(4, 8 + body.length)))
  return result
}
function writeGrayPng(path: string, image: GrayscaleImage): void {
  const header = new Uint8Array(13)
  new DataView(header.buffer).setUint32(0, image.width); new DataView(header.buffer).setUint32(4, image.height); header[8] = 8
  const raw = new Uint8Array((image.width + 1) * image.height)
  for (let y = 0; y < image.height; y += 1) raw.set(image.data.subarray(y * image.width, (y + 1) * image.width), y * (image.width + 1) + 1)
  writeFileSync(path, Buffer.concat([Uint8Array.from([137, 80, 78, 71, 13, 10, 26, 10]), pngChunk('IHDR', header), pngChunk('IDAT', deflateSync(raw)), pngChunk('IEND', new Uint8Array())]))
}
function readGrayPng(path: string): GrayscaleImage {
  const file = readFileSync(path)
  const width = file.readUInt32BE(16); const height = file.readUInt32BE(20)
  expect(file[25]).toBe(0)
  const idat: Buffer[] = []
  for (let offset = 8; offset < file.length;) {
    const length = file.readUInt32BE(offset)
    if (file.toString('latin1', offset + 4, offset + 8) === 'IDAT') idat.push(file.subarray(offset + 8, offset + 8 + length))
    offset += 12 + length
  }
  const raw = inflateSync(Buffer.concat(idat))
  const data = new Uint8Array(width * height)
  for (let y = 0; y < height; y += 1) {
    expect(raw[y * (width + 1)]).toBe(0)
    data.set(raw.subarray(y * (width + 1) + 1, (y + 1) * (width + 1)), y * width)
  }
  return { width, height, data }
}

describe('Crockford Base32 and CRC32', () => {
  it('round-trips bytes and tolerates separators, lower case, and I/L/O slips', () => {
    const bytes = Uint8Array.from({ length: 57 }, (_, index) => (index * 37 + 11) & 0xff)
    const encoded = toCrockfordBase32(bytes)
    expect(encoded).toMatch(/^[0-9A-HJKMNP-TV-Z]{92}$/u)
    expect(fromCrockfordBase32(encoded, 57)).toEqual(bytes)
    const sloppy = encoded.toLowerCase().replace(/1/gu, 'l').replace(/0/gu, 'o').match(/.{1,4}/gu)!.join(' - ')
    expect(fromCrockfordBase32(sloppy, 57)).toEqual(bytes)
    expect(() => fromCrockfordBase32('U', 1)).toThrow()
  })
  it('matches the standard CRC-32 check value', () => {
    expect(crc32(new TextEncoder().encode('123456789'))).toBe(0xcbf43926)
  })
})

describe('.kvkey recovery sheet', () => {
  it('encodes a key file into a QR string plus 23 groups and decodes both forms back to the same secret', async () => {
    const keyFile = await generateKeyFile(new TextEncoder().encode('sheet-test'))
    const code = await encodeKeyFileRecovery(keyFile)
    expect(code.qrText.startsWith('KVKEY1:')).toBe(true)
    expect(code.groups).toHaveLength(23)
    expect(code.groups.join('')).toHaveLength(92)
    const fromQr = await decodeKeyFileRecovery(code.qrText)
    const fromTyped = await decodeKeyFileRecovery(code.groups.join('-').toLowerCase())
    expect(fromQr.keyId).toBe(keyFile.keyId)
    expect(fromQr.keyData).toBe(keyFile.keyData)
    expect(fromQr.checksum).toBe(keyFile.checksum)
    expect(fromTyped).toEqual(fromQr)
    expect(Math.abs(Date.parse(fromQr.createdAt) - Date.parse(keyFile.createdAt))).toBeLessThan(1000)
    expect(await readKeyFileSecret(fromQr)).toEqual(await readKeyFileSecret(keyFile))
  })

  it('detects a single mistyped character through the CRC', async () => {
    const keyFile = await generateKeyFile()
    const { groups } = await encodeKeyFileRecovery(keyFile)
    const typo = groups.slice()
    typo[5] = typo[5]!.replace(/^./u, (character) => (character === 'A' ? 'B' : 'A'))
    await expect(decodeKeyFileRecovery(typo.join(' '))).rejects.toThrow(/check failed/u)
  })

  it('prints the QR to a real PNG file and recovers the identical key file from that file', async () => {
    const keyFile = await generateKeyFile()
    const { qrText } = await encodeKeyFileRecovery(keyFile)
    const matrix = encodeQr(qrText, { errorCorrection: 'Q' })
    const path = join(outputDirectory, `kvkey-recovery-${keyFile.keyId.slice(0, 8)}.png`)
    writeGrayPng(path, qrToGrayscale(matrix, 8, 4))
    const scanned = decodeQrImage(readGrayPng(path))
    expect(scanned.text).toBe(qrText)
    const recovered = await decodeKeyFileRecovery(scanned.text)
    expect(recovered.keyId).toBe(keyFile.keyId)
    expect(recovered.keyData).toBe(keyFile.keyData)
    expect(recovered.checksum).toBe(keyFile.checksum)
  })
})
