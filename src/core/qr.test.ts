/// <reference types="node" />
import { spawnSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { deflateSync, inflateSync } from 'node:zlib'
import { describe, expect, it } from 'vitest'
import { decodeQrImage, decodeQrMatrix, encodeQr, qrToGrayscale, qrToSvg, rgbaToGrayscale, type GrayscaleImage, type QrErrorCorrection } from './qr'

const outputDirectory = join(tmpdir(), 'key-vault-qr-test')
mkdirSync(outputDirectory, { recursive: true })

// Minimal real PNG writer/reader (8-bit grayscale or RGB/RGBA, non-interlaced) used only by this test.
const CRC_TABLE = new Uint32Array(256).map((_, index) => {
  let value = index
  for (let bit = 0; bit < 8; bit += 1) value = value & 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1
  return value >>> 0
})
function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff]! ^ (crc >>> 8)
  return (crc ^ 0xffffffff) >>> 0
}
function chunk(type: string, body: Uint8Array): Uint8Array {
  const typeBytes = new TextEncoder().encode(type)
  const result = new Uint8Array(12 + body.length)
  new DataView(result.buffer).setUint32(0, body.length)
  result.set(typeBytes, 4); result.set(body, 8)
  new DataView(result.buffer).setUint32(8 + body.length, crc32(result.subarray(4, 8 + body.length)))
  return result
}
function writePng(path: string, image: GrayscaleImage): void {
  const header = new Uint8Array(13)
  const view = new DataView(header.buffer)
  view.setUint32(0, image.width); view.setUint32(4, image.height); header[8] = 8; header[9] = 0
  const raw = new Uint8Array((image.width + 1) * image.height)
  for (let y = 0; y < image.height; y += 1) raw.set(image.data.subarray(y * image.width, (y + 1) * image.width), y * (image.width + 1) + 1)
  const signature = Uint8Array.from([137, 80, 78, 71, 13, 10, 26, 10])
  writeFileSync(path, Buffer.concat([signature, chunk('IHDR', header), chunk('IDAT', deflateSync(raw)), chunk('IEND', new Uint8Array())]))
}
function readPng(path: string): GrayscaleImage {
  const file = readFileSync(path)
  expect(Array.from(file.subarray(0, 8))).toEqual([137, 80, 78, 71, 13, 10, 26, 10])
  let offset = 8
  let width = 0; let height = 0; let colorType = 0; let bitDepth = 0
  const idat: Buffer[] = []
  while (offset < file.length) {
    const length = file.readUInt32BE(offset)
    const type = file.toString('latin1', offset + 4, offset + 8)
    const body = file.subarray(offset + 8, offset + 8 + length)
    if (type === 'IHDR') { width = body.readUInt32BE(0); height = body.readUInt32BE(4); bitDepth = body[8]!; colorType = body[9]!; expect(body[12]).toBe(0) }
    if (type === 'IDAT') idat.push(body)
    offset += 12 + length
  }
  expect(bitDepth).toBe(8)
  const channels = { 0: 1, 2: 3, 4: 2, 6: 4 }[colorType]
  if (!channels) throw new Error(`Unsupported PNG color type ${colorType}`)
  const raw = inflateSync(Buffer.concat(idat))
  const stride = width * channels
  const pixels = new Uint8Array(stride * height)
  for (let y = 0; y < height; y += 1) {
    const filter = raw[y * (stride + 1)]!
    const line = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1))
    const previous = y > 0 ? pixels.subarray((y - 1) * stride, y * stride) : new Uint8Array(stride)
    const current = pixels.subarray(y * stride, (y + 1) * stride)
    for (let index = 0; index < stride; index += 1) {
      const left = index >= channels ? current[index - channels]! : 0
      const up = previous[index]!
      const upLeft = index >= channels ? previous[index - channels]! : 0
      let predictor = 0
      if (filter === 1) predictor = left
      else if (filter === 2) predictor = up
      else if (filter === 3) predictor = Math.floor((left + up) / 2)
      else if (filter === 4) {
        const estimate = left + up - upLeft
        const pa = Math.abs(estimate - left); const pb = Math.abs(estimate - up); const pc = Math.abs(estimate - upLeft)
        predictor = pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft
      }
      current[index] = (line[index]! + predictor) & 0xff
    }
  }
  if (channels === 1) return { width, height, data: pixels }
  if (channels === 2) { const data = new Uint8Array(width * height); for (let index = 0; index < data.length; index += 1) data[index] = pixels[index * 2]!; return { width, height, data } }
  if (channels === 3) { const rgba = new Uint8Array(width * height * 4); for (let index = 0; index < width * height; index += 1) { rgba.set(pixels.subarray(index * 3, index * 3 + 3), index * 4); rgba[index * 4 + 3] = 255 } return rgbaToGrayscale(rgba, width, height) }
  return rgbaToGrayscale(pixels, width, height)
}

function pythonWithOpenCv(): string | null {
  for (const executable of ['python', 'python3', 'py']) {
    const probe = spawnSync(executable, ['-c', 'import cv2, numpy; print(cv2.__version__)'], { encoding: 'utf-8' })
    if (probe.status === 0) return executable
  }
  return null
}

describe('QR encoder / decoder round trip', () => {
  const levels: QrErrorCorrection[] = ['L', 'M', 'Q', 'H']
  it('round-trips byte payloads across versions 1-40 and every error-correction level', () => {
    const lengths = [1, 17, 40, 100, 300, 700, 1200, 2000]
    let symbols = 0
    for (const level of levels) for (const length of lengths) {
      const text = Array.from({ length }, (_, index) => String.fromCharCode(0x20 + ((index * 7) % 95))).join('')
      let matrix
      try { matrix = encodeQr(text, { errorCorrection: level }) } catch { continue }
      const decoded = decodeQrMatrix(matrix.modules)
      expect(decoded.text).toBe(text)
      expect(decoded.version).toBe(matrix.version)
      expect(decoded.errorCorrection).toBe(level)
      expect(decoded.mask).toBe(matrix.mask)
      expect(decoded.correctedCodewords).toBe(0)
      symbols += 1
    }
    expect(symbols).toBeGreaterThanOrEqual(28)
    const largest = encodeQr('x'.repeat(2953), { errorCorrection: 'L' })
    expect(largest.version).toBe(40)
    expect(decodeQrMatrix(largest.modules).text).toBe('x'.repeat(2953))
  })

  it('decodes every explicit mask pattern and Japanese UTF-8 text', () => {
    const text = '鍵ハブ回復シート / 追加端末ペアリング 2026-08-23'
    for (let mask = 0; mask < 8; mask += 1) {
      const matrix = encodeQr(text, { errorCorrection: 'Q', mask })
      expect(matrix.mask).toBe(mask)
      expect(decodeQrMatrix(matrix.modules).text).toBe(text)
    }
  })

  it('repairs damaged modules with Reed-Solomon up to the level capacity', () => {
    const text = 'damage-tolerance-check-' + 'z'.repeat(60)
    const matrix = encodeQr(text, { errorCorrection: 'H' })
    const damaged = matrix.modules.map((row) => row.slice())
    // Flip a 6x6 block of data modules in the bottom-right quadrant (well away from function patterns).
    const start = matrix.size - 12
    for (let y = start; y < start + 6; y += 1) for (let x = start; x < start + 6; x += 1) damaged[y]![x] = !damaged[y]![x]
    const decoded = decodeQrMatrix(damaged)
    expect(decoded.text).toBe(text)
    expect(decoded.correctedCodewords).toBeGreaterThan(0)
  })

  it('rejects a grid with no QR structure', () => {
    const noise = Array.from({ length: 25 }, (_, y) => Array.from({ length: 25 }, (_, x) => (x * 31 + y * 17) % 3 === 0))
    expect(() => decodeQrMatrix(noise)).toThrow()
  })
})

describe('QR bitmap locator with real PNG files', () => {
  it('writes a PNG recovery symbol to disk and decodes it back from the file', () => {
    const text = 'KVKEY1:' + 'ABCDEFGHJKMNPQRSTVWXYZ234567'.repeat(3)
    const matrix = encodeQr(text, { errorCorrection: 'M' })
    const path = join(outputDirectory, 'recovery-sheet.png')
    writePng(path, qrToGrayscale(matrix, 6, 4))
    const located = decodeQrImage(readPng(path))
    expect(located.text).toBe(text)
    expect(located.version).toBe(matrix.version)
    expect(located.corners).toHaveLength(4)
    expect(located.corners[0]!.x).toBeCloseTo(24, 0)
  })

  it('decodes a rotated, scaled, and noisy rendering (camera-like conditions)', () => {
    const text = '{"format":"key-vault-device-pairing","version":1,"pairingCode":"0123456789abcdef"}'
    const matrix = encodeQr(text, { errorCorrection: 'M' })
    const source = qrToGrayscale(matrix, 5, 4)
    const width = 480; const height = 360
    const data = new Uint8Array(width * height)
    const angle = 0.35
    const scale = 1.6
    const cx = width / 2; const cy = height / 2
    let seed = 12345
    const random = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff }
    for (let y = 0; y < height; y += 1) for (let x = 0; x < width; x += 1) {
      const dx = (x - cx) / scale; const dy = (y - cy) / scale
      const sx = Math.round(dx * Math.cos(angle) + dy * Math.sin(angle) + source.width / 2)
      const sy = Math.round(-dx * Math.sin(angle) + dy * Math.cos(angle) + source.height / 2)
      const inside = sx >= 0 && sy >= 0 && sx < source.width && sy < source.height
      const base = inside ? source.data[sy * source.width + sx]! : 200
      const shaded = base * (0.55 + 0.35 * (x / width)) + 30
      data[y * width + x] = Math.max(0, Math.min(255, Math.round(shaded + (random() - 0.5) * 40)))
    }
    const path = join(outputDirectory, 'rotated-noisy.png')
    writePng(path, { width, height, data })
    const located = decodeQrImage(readPng(path))
    expect(located.text).toBe(text)
  })

  it('produces an SVG with the expected module count', () => {
    const matrix = encodeQr('svg', { errorCorrection: 'L' })
    const svg = qrToSvg(matrix, { moduleSize: 3, quietZone: 2, title: 'Key <Vault>' })
    expect(svg).toContain('<title>Key &lt;Vault&gt;</title>')
    expect(svg).toContain(`viewBox="0 0 ${(matrix.size + 4) * 3} ${(matrix.size + 4) * 3}"`)
    const darkModules = matrix.modules.flat().filter(Boolean).length
    expect(svg.split('M').length - 1).toBe(darkModules)
  })
})

describe('QR interoperability with OpenCV (independent implementation)', () => {
  const python = pythonWithOpenCv()
  // Each test starts a Python interpreter and imports OpenCV: 0.35 s alone, but 5.4-5.7 s while the whole src suite
  // runs in parallel on a busy PC (measured 2026-12-01). vitest's 5 s default is for in-process work.
  const EXTERNAL_PROCESS_TIMEOUT_MS = 30_000
  it.skipIf(!python)('OpenCV reads symbols produced by this encoder', () => {
    const samples = ['KVKEY1:OPENCV', 'https://key-vault.example/pair?code=ABCDEF0123456789', 'x'.repeat(500)]
    const paths = samples.map((text, index) => {
      const path = join(outputDirectory, `own-encoder-${index}.png`)
      writePng(path, qrToGrayscale(encodeQr(text, { errorCorrection: index === 2 ? 'L' : 'M' }), 6, 4))
      return path
    })
    // One interpreter for all samples: importing cv2 is the slow part (about 0.6 s alone, several seconds on a busy PC),
    // and paying it once per sample pushed this test past vitest's 5 s on 2026-12-01.
    const result = spawnSync(python!, ['-c', 'import cv2,sys,json; d=cv2.QRCodeDetector(); sys.stdout.buffer.write(json.dumps([d.detectAndDecode(cv2.imread(p))[0] for p in sys.argv[1:]]).encode("utf-8"))', ...paths], { encoding: 'utf-8' })
    expect(result.status, result.stderr).toBe(0)
    expect(JSON.parse(result.stdout)).toEqual(samples)
  }, EXTERNAL_PROCESS_TIMEOUT_MS)
  it.skipIf(!python)('this decoder reads symbols produced by OpenCV', () => {
    const samples = ['KVKEY1:FROM-OPENCV', '{"format":"key-vault-device-pairing","version":1}', '7'.repeat(120)]
    const paths = samples.map((_, index) => join(outputDirectory, `opencv-encoder-${index}.png`))
    // Arguments alternate path, text; one interpreter writes every sample (see the reader test above for why).
    const result = spawnSync(python!, ['-c', 'import cv2,sys\nfor path,text in zip(sys.argv[1::2],sys.argv[2::2]):\n p=cv2.QRCodeEncoder_Params(); p.correction_level=cv2.QRCODE_ENCODER_CORRECT_LEVEL_M; img=cv2.QRCodeEncoder.create(p).encode(text); img=cv2.resize(img,None,fx=6,fy=6,interpolation=cv2.INTER_NEAREST); img=cv2.copyMakeBorder(img,24,24,24,24,cv2.BORDER_CONSTANT,value=255); cv2.imwrite(path,img)', ...paths.flatMap((path, index) => [path, samples[index]!])], { encoding: 'utf-8' })
    expect(result.status, result.stderr).toBe(0)
    for (const [index, text] of samples.entries()) expect(decodeQrImage(readPng(paths[index]!)).text).toBe(text)
  }, EXTERNAL_PROCESS_TIMEOUT_MS)
})
