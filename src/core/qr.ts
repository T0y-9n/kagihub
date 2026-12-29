/**
 * Self-contained QR Code (ISO/IEC 18004) encoder and decoder.
 *
 * No external dependency: Key Vault keeps recovery sheets and pairing codes
 * inside the PWA, so the symbol generator and the reader both live here.
 *
 * Encoder: byte mode, versions 1-40, error correction L/M/Q/H, automatic
 * version and mask selection.
 * Decoder: module-grid decoding (format/version info, unmask, de-interleave,
 * Reed-Solomon error correction, numeric/alphanumeric/byte segments) and a
 * bitmap locator (adaptive binarizer, finder-pattern search, perspective
 * sampling) for camera frames and image files.
 */

export type QrErrorCorrection = 'L' | 'M' | 'Q' | 'H'

export interface QrMatrix {
  version: number
  size: number
  errorCorrection: QrErrorCorrection
  mask: number
  /** Row-major module bits; `true` is a dark module. */
  modules: boolean[][]
}

export interface QrDecoded {
  version: number
  errorCorrection: QrErrorCorrection
  mask: number
  bytes: Uint8Array
  text: string
  /** Number of codewords repaired by Reed-Solomon; 0 when the symbol was clean. */
  correctedCodewords: number
}

export interface GrayscaleImage {
  width: number
  height: number
  /** One luminance byte per pixel, row-major. */
  data: Uint8Array | Uint8ClampedArray
}

export interface QrLocated extends QrDecoded {
  /** Corner points in source-image pixels: top-left, top-right, bottom-right, bottom-left. */
  corners: Array<{ x: number; y: number }>
}

// --------------------------------------------------------------------------
// Tables (ISO/IEC 18004 Table 9, in the compact form used by Nayuki's qrcodegen)
// --------------------------------------------------------------------------

const ECC_CODEWORDS_PER_BLOCK: Record<QrErrorCorrection, number[]> = {
  L: [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
  M: [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
  Q: [-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
  H: [-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
}

const NUM_ERROR_CORRECTION_BLOCKS: Record<QrErrorCorrection, number[]> = {
  L: [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
  M: [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
  Q: [-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
  H: [-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
}

const FORMAT_BITS: Record<QrErrorCorrection, number> = { L: 1, M: 0, Q: 3, H: 2 }
const FORMAT_LEVELS: QrErrorCorrection[] = ['M', 'L', 'H', 'Q']
const ALPHANUMERIC_CHARSET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'

// --------------------------------------------------------------------------
// GF(256) arithmetic with the QR primitive polynomial x^8 + x^4 + x^3 + x^2 + 1
// --------------------------------------------------------------------------

const GF_EXP = new Uint8Array(512)
const GF_LOG = new Uint8Array(256)
;(() => {
  let value = 1
  for (let index = 0; index < 255; index += 1) {
    GF_EXP[index] = value
    GF_LOG[value] = index
    value <<= 1
    if (value & 0x100) value ^= 0x11d
  }
  for (let index = 255; index < 512; index += 1) GF_EXP[index] = GF_EXP[index - 255]!
})()

function gfMultiply(left: number, right: number): number {
  if (left === 0 || right === 0) return 0
  return GF_EXP[GF_LOG[left]! + GF_LOG[right]!]!
}

function gfInverse(value: number): number {
  if (value === 0) throw new Error('GF(256) inverse of zero')
  return GF_EXP[255 - GF_LOG[value]!]!
}

function reedSolomonGenerator(degree: number): Uint8Array {
  let result = new Uint8Array([1])
  for (let index = 0; index < degree; index += 1) {
    const next = new Uint8Array(result.length + 1)
    for (let position = 0; position < result.length; position += 1) {
      next[position] ^= result[position]!
      next[position + 1] ^= gfMultiply(result[position]!, GF_EXP[index]!)
    }
    result = next
  }
  return result
}

function reedSolomonRemainder(data: Uint8Array, generator: Uint8Array): Uint8Array {
  const degree = generator.length - 1
  const result = new Uint8Array(degree)
  for (const byte of data) {
    const factor = byte ^ result[0]!
    result.copyWithin(0, 1)
    result[degree - 1] = 0
    for (let index = 0; index < degree; index += 1) result[index] ^= gfMultiply(generator[index + 1]!, factor)
  }
  return result
}

/**
 * Corrects up to floor(eccLength / 2) byte errors in place.
 * Returns the number of corrected codewords, or throws when uncorrectable.
 */
function reedSolomonCorrect(codewords: Uint8Array, eccLength: number): number {
  const syndromes = new Uint8Array(eccLength)
  let clean = true
  for (let index = 0; index < eccLength; index += 1) {
    let value = 0
    for (const codeword of codewords) value = gfMultiply(value, GF_EXP[index]!) ^ codeword
    syndromes[index] = value
    if (value !== 0) clean = false
  }
  if (clean) return 0

  // Berlekamp-Massey: find the error locator polynomial (coefficients in ascending order).
  let locator = [1]
  let previous = [1]
  let length = 0
  let shift = 1
  let previousDiscrepancy = 1
  for (let step = 0; step < eccLength; step += 1) {
    let discrepancy = syndromes[step]!
    for (let index = 1; index <= length; index += 1) discrepancy ^= gfMultiply(locator[index] ?? 0, syndromes[step - index]!)
    if (discrepancy === 0) {
      shift += 1
      continue
    }
    const scale = gfMultiply(discrepancy, gfInverse(previousDiscrepancy))
    const candidate = locator.slice()
    for (let index = 0; index < previous.length; index += 1) {
      candidate[index + shift] = (candidate[index + shift] ?? 0) ^ gfMultiply(scale, previous[index]!)
    }
    if (2 * length <= step) {
      previous = locator
      previousDiscrepancy = discrepancy
      length = step + 1 - length
      shift = 1
    } else {
      shift += 1
    }
    locator = candidate
  }
  while (locator.length > 1 && locator[locator.length - 1] === 0) locator.pop()
  const errorCount = locator.length - 1
  if (errorCount !== length || errorCount * 2 > eccLength) throw new Error('Too many errors for Reed-Solomon correction')

  // Chien search for error positions.
  const positions: number[] = []
  const total = codewords.length
  for (let position = 0; position < total; position += 1) {
    const inverseRoot = GF_EXP[(255 - (total - 1 - position)) % 255]!
    let value = 0
    let power = 1
    for (const coefficient of locator) {
      value ^= gfMultiply(coefficient, power)
      power = gfMultiply(power, inverseRoot)
    }
    if (value === 0) positions.push(position)
  }
  if (positions.length !== errorCount) throw new Error('Reed-Solomon error locator has no consistent roots')

  // Forney algorithm (first consecutive root b = 0): magnitude = X_j * Omega(X_j^-1) / Lambda'(X_j^-1).
  const evaluator = new Array<number>(eccLength).fill(0)
  for (let index = 0; index < eccLength; index += 1) {
    for (let term = 0; term <= Math.min(index, errorCount); term += 1) {
      evaluator[index] ^= gfMultiply(locator[term] ?? 0, syndromes[index - term]!)
    }
  }
  for (const position of positions) {
    const exponent = total - 1 - position
    const root = GF_EXP[exponent % 255]!
    const inverseRoot = gfInverse(root)
    let omega = 0
    let power = 1
    for (let index = 0; index < errorCount; index += 1) {
      omega ^= gfMultiply(evaluator[index]!, power)
      power = gfMultiply(power, inverseRoot)
    }
    let derivative = 0
    power = 1
    for (let index = 1; index <= errorCount; index += 2) {
      derivative ^= gfMultiply(locator[index] ?? 0, power)
      power = gfMultiply(power, gfMultiply(inverseRoot, inverseRoot))
    }
    if (derivative === 0) throw new Error('Reed-Solomon derivative vanished')
    codewords[position] ^= gfMultiply(root, gfMultiply(omega, gfInverse(derivative)))
  }
  return positions.length
}

// --------------------------------------------------------------------------
// Version geometry
// --------------------------------------------------------------------------

function rawDataModules(version: number): number {
  let result = (16 * version + 128) * version + 64
  if (version >= 2) {
    const alignCount = Math.floor(version / 7) + 2
    result -= (25 * alignCount - 10) * alignCount - 55
    if (version >= 7) result -= 36
  }
  return result
}

function dataCodewordCount(version: number, level: QrErrorCorrection): number {
  return Math.floor(rawDataModules(version) / 8) - ECC_CODEWORDS_PER_BLOCK[level][version]! * NUM_ERROR_CORRECTION_BLOCKS[level][version]!
}

function alignmentPositions(version: number): number[] {
  if (version === 1) return []
  const count = Math.floor(version / 7) + 2
  const size = version * 4 + 17
  const step = version === 32 ? 26 : Math.ceil((version * 4 + 4) / (count * 2 - 2)) * 2
  const result = [6]
  for (let index = 0, position = size - 7; index < count - 1; index += 1, position -= step) result.splice(1, 0, position)
  return result
}

function formatInfoBits(level: QrErrorCorrection, mask: number): number {
  const data = (FORMAT_BITS[level] << 3) | mask
  let remainder = data
  for (let index = 0; index < 10; index += 1) remainder = (remainder << 1) ^ ((remainder >>> 9) * 0x537)
  return ((data << 10) | remainder) ^ 0x5412
}

function versionInfoBits(version: number): number {
  let remainder = version
  for (let index = 0; index < 12; index += 1) remainder = (remainder << 1) ^ ((remainder >>> 11) * 0x1f25)
  return (version << 12) | remainder
}

function maskBit(mask: number, x: number, y: number): boolean {
  switch (mask) {
    case 0: return (x + y) % 2 === 0
    case 1: return y % 2 === 0
    case 2: return x % 3 === 0
    case 3: return (x + y) % 3 === 0
    case 4: return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0
    case 5: return ((x * y) % 2) + ((x * y) % 3) === 0
    case 6: return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0
    case 7: return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0
    default: throw new Error('Invalid mask')
  }
}

/** Marks every function-pattern module (finder, separator, timing, alignment, format, version, dark). */
function functionModuleMap(version: number): boolean[][] {
  const size = version * 4 + 17
  const map = Array.from({ length: size }, () => new Array<boolean>(size).fill(false))
  const fill = (x0: number, y0: number, width: number, height: number) => {
    for (let y = y0; y < y0 + height; y += 1) for (let x = x0; x < x0 + width; x += 1) if (y >= 0 && x >= 0 && y < size && x < size) map[y]![x] = true
  }
  for (let index = 0; index < size; index += 1) { map[6]![index] = true; map[index]![6] = true }
  fill(0, 0, 9, 9); fill(size - 8, 0, 8, 9); fill(0, size - 8, 9, 8)
  const positions = alignmentPositions(version)
  for (let row = 0; row < positions.length; row += 1) {
    for (let column = 0; column < positions.length; column += 1) {
      if ((row === 0 && column === 0) || (row === 0 && column === positions.length - 1) || (row === positions.length - 1 && column === 0)) continue
      fill(positions[column]! - 2, positions[row]! - 2, 5, 5)
    }
  }
  if (version >= 7) { fill(size - 11, 0, 3, 6); fill(0, size - 11, 6, 3) }
  return map
}

/** Visits data-region modules in placement order (ISO 18004 §7.7.3). */
function forEachDataModule(size: number, isFunction: boolean[][], visit: (x: number, y: number) => void): void {
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5
    for (let vertical = 0; vertical < size; vertical += 1) {
      for (let offset = 0; offset < 2; offset += 1) {
        const x = right - offset
        const upward = ((right + 1) & 2) === 0
        const y = upward ? size - 1 - vertical : vertical
        if (!isFunction[y]![x]) visit(x, y)
      }
    }
  }
}

// --------------------------------------------------------------------------
// Encoder
// --------------------------------------------------------------------------

class BitBuffer {
  bits: number[] = []
  append(value: number, length: number): void {
    for (let index = length - 1; index >= 0; index -= 1) this.bits.push((value >>> index) & 1)
  }
}

function encodeSegments(bytes: Uint8Array, version: number, level: QrErrorCorrection): Uint8Array {
  const capacityBits = dataCodewordCount(version, level) * 8
  const buffer = new BitBuffer()
  buffer.append(0b0100, 4)
  buffer.append(bytes.length, version <= 9 ? 8 : 16)
  for (const byte of bytes) buffer.append(byte, 8)
  if (buffer.bits.length > capacityBits) throw new Error('Data does not fit in the selected QR version')
  buffer.append(0, Math.min(4, capacityBits - buffer.bits.length))
  while (buffer.bits.length % 8 !== 0) buffer.bits.push(0)
  for (let pad = 0xec; buffer.bits.length < capacityBits; pad ^= 0xec ^ 0x11) buffer.append(pad, 8)
  const result = new Uint8Array(buffer.bits.length / 8)
  for (let index = 0; index < buffer.bits.length; index += 1) result[index >>> 3] |= buffer.bits[index]! << (7 - (index & 7))
  return result
}

interface BlockLayout { blockCount: number; eccLength: number; shortBlocks: number; shortLength: number; rawCodewords: number }

function blockLayout(version: number, level: QrErrorCorrection): BlockLayout {
  const blockCount = NUM_ERROR_CORRECTION_BLOCKS[level][version]!
  const eccLength = ECC_CODEWORDS_PER_BLOCK[level][version]!
  const rawCodewords = Math.floor(rawDataModules(version) / 8)
  return { blockCount, eccLength, shortBlocks: blockCount - (rawCodewords % blockCount), shortLength: Math.floor(rawCodewords / blockCount), rawCodewords }
}

function interleave(data: Uint8Array, version: number, level: QrErrorCorrection): Uint8Array {
  const layout = blockLayout(version, level)
  const generator = reedSolomonGenerator(layout.eccLength)
  const blocks: Uint8Array[] = []
  for (let index = 0, offset = 0; index < layout.blockCount; index += 1) {
    const dataLength = layout.shortLength - layout.eccLength + (index < layout.shortBlocks ? 0 : 1)
    const chunk = data.slice(offset, offset + dataLength)
    offset += dataLength
    const block = new Uint8Array(layout.shortLength + 1)
    block.set(chunk)
    block.set(reedSolomonRemainder(chunk, generator), layout.shortLength + 1 - layout.eccLength)
    blocks.push(block)
  }
  const result: number[] = []
  for (let index = 0; index < layout.shortLength + 1; index += 1) {
    blocks.forEach((block, blockIndex) => {
      // Short blocks carry a zero placeholder at the end of their data part; it is skipped here.
      if (index === layout.shortLength - layout.eccLength && blockIndex < layout.shortBlocks) return
      result.push(block[index]!)
    })
  }
  if (result.length !== layout.rawCodewords) throw new Error('Interleave produced an unexpected codeword count')
  return Uint8Array.from(result)
}

function drawFunctionPatterns(modules: boolean[][], version: number, level: QrErrorCorrection, mask: number): void {
  const size = modules.length
  const set = (x: number, y: number, dark: boolean) => { if (x >= 0 && y >= 0 && x < size && y < size) modules[y]![x] = dark }
  for (let index = 0; index < size; index += 1) { set(6, index, index % 2 === 0); set(index, 6, index % 2 === 0) }
  const finder = (cx: number, cy: number) => {
    for (let dy = -4; dy <= 4; dy += 1) for (let dx = -4; dx <= 4; dx += 1) {
      const distance = Math.max(Math.abs(dx), Math.abs(dy))
      set(cx + dx, cy + dy, distance !== 2 && distance !== 4)
    }
  }
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4)
  const positions = alignmentPositions(version)
  for (let row = 0; row < positions.length; row += 1) for (let column = 0; column < positions.length; column += 1) {
    if ((row === 0 && column === 0) || (row === 0 && column === positions.length - 1) || (row === positions.length - 1 && column === 0)) continue
    for (let dy = -2; dy <= 2; dy += 1) for (let dx = -2; dx <= 2; dx += 1) set(positions[column]! + dx, positions[row]! + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1)
  }
  const format = formatInfoBits(level, mask)
  const bit = (index: number) => ((format >>> index) & 1) === 1
  for (let index = 0; index <= 5; index += 1) set(8, index, bit(index))
  set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8))
  for (let index = 9; index < 15; index += 1) set(14 - index, 8, bit(index))
  for (let index = 0; index < 8; index += 1) set(size - 1 - index, 8, bit(index))
  for (let index = 8; index < 15; index += 1) set(8, size - 15 + index, bit(index))
  set(8, size - 8, true)
  if (version >= 7) {
    const info = versionInfoBits(version)
    for (let index = 0; index < 18; index += 1) {
      const dark = ((info >>> index) & 1) === 1
      const a = size - 11 + (index % 3)
      const b = Math.floor(index / 3)
      set(a, b, dark); set(b, a, dark)
    }
  }
}

function finderLikePatterns(history: number[]): number {
  const unit = history[1]!
  const core = unit > 0 && history[2] === unit && history[3] === unit * 3 && history[4] === unit && history[5] === unit
  return (core && history[0]! >= unit * 4 && history[6]! >= unit ? 1 : 0) + (core && history[6]! >= unit * 4 && history[0]! >= unit ? 1 : 0)
}

function penaltyScore(modules: boolean[][]): number {
  const size = modules.length
  let score = 0
  const lineScore = (read: (index: number, position: number) => boolean) => {
    for (let index = 0; index < size; index += 1) {
      let color = false
      let run = 0
      const history = [0, 0, 0, 0, 0, 0, 0]
      const addRun = (length: number) => { history.pop(); history.unshift(length) }
      for (let position = 0; position < size; position += 1) {
        const dark = read(index, position)
        if (dark === color) {
          run += 1
          if (run === 5) score += 3
          else if (run > 5) score += 1
        } else {
          addRun(run)
          if (!color) score += finderLikePatterns(history) * 40
          color = dark
          run = 1
        }
      }
      if (color) { addRun(run); run = 0 }
      addRun(run + size)
      score += finderLikePatterns(history) * 40
    }
  }
  lineScore((y, x) => modules[y]![x]!)
  lineScore((x, y) => modules[y]![x]!)
  for (let y = 0; y < size - 1; y += 1) for (let x = 0; x < size - 1; x += 1) {
    const value = modules[y]![x]!
    if (value === modules[y]![x + 1] && value === modules[y + 1]![x] && value === modules[y + 1]![x + 1]) score += 3
  }
  let dark = 0
  for (const row of modules) for (const module of row) if (module) dark += 1
  const total = size * size
  score += (Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1) * 10
  return score
}

export function qrMinimumVersion(byteLength: number, level: QrErrorCorrection, minimum = 1): number {
  for (let version = Math.max(1, minimum); version <= 40; version += 1) {
    const needed = 4 + (version <= 9 ? 8 : 16) + byteLength * 8
    if (needed <= dataCodewordCount(version, level) * 8) return version
  }
  throw new Error('Data is too long for a QR Code')
}

export function encodeQr(input: string | Uint8Array, options: { errorCorrection?: QrErrorCorrection; minimumVersion?: number; mask?: number } = {}): QrMatrix {
  const level = options.errorCorrection ?? 'M'
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input
  const version = qrMinimumVersion(bytes.length, level, options.minimumVersion)
  const size = version * 4 + 17
  const codewords = interleave(encodeSegments(bytes, version, level), version, level)
  const isFunction = functionModuleMap(version)
  const build = (mask: number): boolean[][] => {
    const modules = Array.from({ length: size }, () => new Array<boolean>(size).fill(false))
    drawFunctionPatterns(modules, version, level, mask)
    let bitIndex = 0
    forEachDataModule(size, isFunction, (x, y) => {
      const dark = bitIndex < codewords.length * 8 ? ((codewords[bitIndex >>> 3]! >>> (7 - (bitIndex & 7))) & 1) === 1 : false
      bitIndex += 1
      modules[y]![x] = dark !== maskBit(mask, x, y)
    })
    return modules
  }
  if (options.mask !== undefined) return { version, size, errorCorrection: level, mask: options.mask, modules: build(options.mask) }
  let best: { mask: number; modules: boolean[][]; score: number } | null = null
  for (let mask = 0; mask < 8; mask += 1) {
    const modules = build(mask)
    const score = penaltyScore(modules)
    if (!best || score < best.score) best = { mask, modules, score }
  }
  return { version, size, errorCorrection: level, mask: best!.mask, modules: best!.modules }
}

/** Renders an SVG string with a quiet zone of 4 modules; colors are CSS values. */
export function qrToSvg(matrix: QrMatrix, options: { moduleSize?: number; quietZone?: number; dark?: string; light?: string; title?: string } = {}): string {
  const scale = options.moduleSize ?? 4
  const quiet = options.quietZone ?? 4
  const total = (matrix.size + quiet * 2) * scale
  let path = ''
  for (let y = 0; y < matrix.size; y += 1) for (let x = 0; x < matrix.size; x += 1) if (matrix.modules[y]![x]) path += `M${(x + quiet) * scale} ${(y + quiet) * scale}h${scale}v${scale}h-${scale}z`
  const title = options.title ? `<title>${options.title.replace(/[&<>]/gu, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[character]!)}</title>` : ''
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${total}" height="${total}" shape-rendering="crispEdges" role="img">${title}<rect width="${total}" height="${total}" fill="${options.light ?? '#ffffff'}"/><path d="${path}" fill="${options.dark ?? '#000000'}"/></svg>`
}

/** Renders the module grid into a luminance bitmap (0 = dark, 255 = light) with a quiet zone. */
export function qrToGrayscale(matrix: QrMatrix, moduleSize = 4, quietZone = 4): GrayscaleImage {
  const size = (matrix.size + quietZone * 2) * moduleSize
  const data = new Uint8Array(size * size).fill(255)
  for (let y = 0; y < matrix.size; y += 1) for (let x = 0; x < matrix.size; x += 1) {
    if (!matrix.modules[y]![x]) continue
    for (let dy = 0; dy < moduleSize; dy += 1) {
      const row = ((y + quietZone) * moduleSize + dy) * size
      data.fill(0, row + (x + quietZone) * moduleSize, row + (x + quietZone + 1) * moduleSize)
    }
  }
  return { width: size, height: size, data }
}

// --------------------------------------------------------------------------
// Module-grid decoder
// --------------------------------------------------------------------------

function readFormatInfo(modules: boolean[][]): { level: QrErrorCorrection; mask: number } {
  const size = modules.length
  const read = (x: number, y: number) => (modules[y]![x] ? 1 : 0)
  let first = 0
  for (let index = 0; index <= 5; index += 1) first |= read(8, index) << index
  first |= read(8, 7) << 6; first |= read(8, 8) << 7; first |= read(7, 8) << 8
  for (let index = 9; index < 15; index += 1) first |= read(14 - index, 8) << index
  let second = 0
  for (let index = 0; index < 8; index += 1) second |= read(size - 1 - index, 8) << index
  for (let index = 8; index < 15; index += 1) second |= read(8, size - 15 + index) << index
  let best: { distance: number; level: QrErrorCorrection; mask: number } | null = null
  for (let level = 0; level < 4; level += 1) for (let mask = 0; mask < 8; mask += 1) {
    const expected = formatInfoBits(FORMAT_LEVELS[level]!, mask)
    for (const candidate of [first, second]) {
      let distance = 0
      for (let difference = candidate ^ expected; difference; difference &= difference - 1) distance += 1
      if (!best || distance < best.distance) best = { distance, level: FORMAT_LEVELS[level]!, mask }
    }
  }
  if (!best || best.distance > 3) throw new Error('QR format information is unreadable')
  return { level: best.level, mask: best.mask }
}

function readVersionInfo(modules: boolean[][]): number {
  const size = modules.length
  const nominal = (size - 17) / 4
  if (nominal < 7) return nominal
  let first = 0
  let second = 0
  for (let index = 0; index < 18; index += 1) {
    const a = size - 11 + (index % 3)
    const b = Math.floor(index / 3)
    first |= (modules[b]![a] ? 1 : 0) << index
    second |= (modules[a]![b] ? 1 : 0) << index
  }
  let best: { distance: number; version: number } | null = null
  for (let version = 7; version <= 40; version += 1) {
    const expected = versionInfoBits(version)
    for (const candidate of [first, second]) {
      let distance = 0
      for (let difference = candidate ^ expected; difference; difference &= difference - 1) distance += 1
      if (!best || distance < best.distance) best = { distance, version }
    }
  }
  if (!best || best.distance > 3) throw new Error('QR version information is unreadable')
  if (best.version !== nominal) throw new Error('QR version information disagrees with the symbol size')
  return best.version
}

function parseSegments(data: Uint8Array, version: number): Uint8Array {
  let position = 0
  const totalBits = data.length * 8
  const readBits = (count: number): number => {
    if (position + count > totalBits) throw new Error('QR bit stream ended unexpectedly')
    let value = 0
    for (let index = 0; index < count; index += 1, position += 1) value = (value << 1) | ((data[position >>> 3]! >>> (7 - (position & 7))) & 1)
    return value
  }
  const output: number[] = []
  while (position + 4 <= totalBits) {
    const mode = readBits(4)
    if (mode === 0) break
    if (mode === 0b0111) {
      const lead = readBits(8)
      if (lead >= 0x80) readBits(lead >= 0xc0 ? 16 : 8)
      continue
    }
    if (mode === 0b0001) {
      let count = readBits(version <= 9 ? 10 : version <= 26 ? 12 : 14)
      while (count >= 3) { output.push(...String(readBits(10)).padStart(3, '0').split('').map((character) => character.charCodeAt(0))); count -= 3 }
      if (count === 2) output.push(...String(readBits(7)).padStart(2, '0').split('').map((character) => character.charCodeAt(0)))
      else if (count === 1) output.push(String(readBits(4)).charCodeAt(0))
      continue
    }
    if (mode === 0b0010) {
      let count = readBits(version <= 9 ? 9 : version <= 26 ? 11 : 13)
      while (count >= 2) { const pair = readBits(11); output.push(ALPHANUMERIC_CHARSET.charCodeAt(Math.floor(pair / 45)), ALPHANUMERIC_CHARSET.charCodeAt(pair % 45)); count -= 2 }
      if (count === 1) output.push(ALPHANUMERIC_CHARSET.charCodeAt(readBits(6)))
      continue
    }
    if (mode === 0b0100) {
      const count = readBits(version <= 9 ? 8 : 16)
      for (let index = 0; index < count; index += 1) output.push(readBits(8))
      continue
    }
    throw new Error(`Unsupported QR segment mode ${mode.toString(2)}`)
  }
  return Uint8Array.from(output)
}

/** Decodes a module grid (true = dark). Tries the grid as-is and mirrored. */
export function decodeQrMatrix(modules: boolean[][]): QrDecoded {
  const size = modules.length
  if (size < 21 || size > 177 || (size - 17) % 4 !== 0 || modules.some((row) => row.length !== size)) throw new Error('Not a QR module grid')
  const attempt = (grid: boolean[][]): QrDecoded => {
    const version = readVersionInfo(grid)
    const { level, mask } = readFormatInfo(grid)
    const isFunction = functionModuleMap(version)
    const layout = blockLayout(version, level)
    const raw = new Uint8Array(layout.rawCodewords)
    let bitIndex = 0
    forEachDataModule(size, isFunction, (x, y) => {
      if (bitIndex < layout.rawCodewords * 8) {
        const dark = grid[y]![x]! !== maskBit(mask, x, y)
        if (dark) raw[bitIndex >>> 3] |= 1 << (7 - (bitIndex & 7))
      }
      bitIndex += 1
    })
    const blocks: Uint8Array[] = []
    for (let index = 0; index < layout.blockCount; index += 1) blocks.push(new Uint8Array(layout.shortLength + (index < layout.shortBlocks ? 0 : 1)))
    let rawIndex = 0
    const dataLengthOf = (blockIndex: number) => layout.shortLength - layout.eccLength + (blockIndex < layout.shortBlocks ? 0 : 1)
    for (let index = 0; index < layout.shortLength + 1; index += 1) {
      for (let blockIndex = 0; blockIndex < layout.blockCount; blockIndex += 1) {
        const block = blocks[blockIndex]!
        let target: number
        if (index < layout.shortLength - layout.eccLength) target = index
        else if (index === layout.shortLength - layout.eccLength) { if (blockIndex < layout.shortBlocks) continue; target = index }
        else target = index - (blockIndex < layout.shortBlocks ? 1 : 0)
        block[target] = raw[rawIndex]!
        rawIndex += 1
      }
    }
    let corrected = 0
    const dataBytes: number[] = []
    blocks.forEach((block, blockIndex) => {
      corrected += reedSolomonCorrect(block, layout.eccLength)
      dataBytes.push(...block.subarray(0, dataLengthOf(blockIndex)))
    })
    const bytes = parseSegments(Uint8Array.from(dataBytes), version)
    let text: string
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes) } catch { text = new TextDecoder('latin1').decode(bytes) }
    return { version, errorCorrection: level, mask, bytes, text, correctedCodewords: corrected }
  }
  let lastError: unknown
  for (const grid of [modules, modules.map((_, y) => modules.map((row) => row[y]!))]) {
    try { return attempt(grid) } catch (error) { lastError = error }
  }
  throw lastError instanceof Error ? lastError : new Error('QR decoding failed')
}

// --------------------------------------------------------------------------
// Bitmap locator: adaptive binarization, finder search, perspective sampling
// --------------------------------------------------------------------------

interface Point { x: number; y: number }

function binarize(image: GrayscaleImage): Uint8Array {
  const { width, height, data } = image
  const block = 8
  const columns = Math.ceil(width / block)
  const rows = Math.ceil(height / block)
  const means = new Float32Array(columns * rows)
  const minima = new Uint8Array(columns * rows)
  const maxima = new Uint8Array(columns * rows)
  for (let by = 0; by < rows; by += 1) for (let bx = 0; bx < columns; bx += 1) {
    let sum = 0; let count = 0; let min = 255; let max = 0
    for (let y = by * block; y < Math.min(height, (by + 1) * block); y += 1) for (let x = bx * block; x < Math.min(width, (bx + 1) * block); x += 1) {
      const value = data[y * width + x]!
      sum += value; count += 1; if (value < min) min = value; if (value > max) max = value
    }
    means[by * columns + bx] = sum / count; minima[by * columns + bx] = min; maxima[by * columns + bx] = max
  }
  const result = new Uint8Array(width * height)
  for (let by = 0; by < rows; by += 1) for (let bx = 0; bx < columns; bx += 1) {
    let sum = 0; let count = 0; let min = 255; let max = 0
    for (let ny = Math.max(0, by - 2); ny <= Math.min(rows - 1, by + 2); ny += 1) for (let nx = Math.max(0, bx - 2); nx <= Math.min(columns - 1, bx + 2); nx += 1) {
      sum += means[ny * columns + nx]!; count += 1
      min = Math.min(min, minima[ny * columns + nx]!); max = Math.max(max, maxima[ny * columns + nx]!)
    }
    const threshold = max - min < 24 ? (min < 128 ? 256 : -1) : sum / count
    for (let y = by * block; y < Math.min(height, (by + 1) * block); y += 1) for (let x = bx * block; x < Math.min(width, (bx + 1) * block); x += 1) {
      result[y * width + x] = data[y * width + x]! < threshold ? 1 : 0
    }
  }
  return result
}

function finderRatioMatches(runs: number[]): boolean {
  const total = runs.reduce((sum, value) => sum + value, 0)
  if (total < 7 || runs.some((value) => value === 0)) return false
  const unit = total / 7
  const tolerance = unit / 2
  return Math.abs(runs[0]! - unit) < tolerance && Math.abs(runs[1]! - unit) < tolerance && Math.abs(runs[2]! - 3 * unit) < 3 * tolerance && Math.abs(runs[3]! - unit) < tolerance && Math.abs(runs[4]! - unit) < tolerance
}

interface FinderCandidate { x: number; y: number; moduleSize: number; hits: number }

/** Measures the 1:1:3:1:1 run pattern through (cx, cy) along one axis; returns the center and unit or null. */
function crossCheck(bits: Uint8Array, width: number, height: number, cx: number, cy: number, vertical: boolean, expectedTotal: number): { center: number; unit: number } | null {
  const limit = vertical ? height : width
  const at = (position: number) => bits[vertical ? position * width + cx : cy * width + position]!
  const start = vertical ? cy : cx
  if (at(start) !== 1) return null
  const runs = [0, 0, 0, 0, 0]
  let position = start
  while (position >= 0 && at(position) === 1) { runs[2] += 1; position -= 1 }
  if (position < 0) return null
  while (position >= 0 && at(position) === 0 && runs[1]! <= expectedTotal) { runs[1] += 1; position -= 1 }
  if (position < 0 || runs[1]! > expectedTotal) return null
  while (position >= 0 && at(position) === 1 && runs[0]! <= expectedTotal) { runs[0] += 1; position -= 1 }
  const first = position + 1
  position = start + 1
  while (position < limit && at(position) === 1) { runs[2] += 1; position += 1 }
  if (position >= limit) return null
  while (position < limit && at(position) === 0 && runs[3]! <= expectedTotal) { runs[3] += 1; position += 1 }
  if (position >= limit || runs[3]! > expectedTotal) return null
  while (position < limit && at(position) === 1 && runs[4]! <= expectedTotal) { runs[4] += 1; position += 1 }
  const total = runs.reduce((sum, value) => sum + value, 0)
  if (Math.abs(total - expectedTotal) * 5 >= expectedTotal * 2 || !finderRatioMatches(runs)) return null
  return { center: first + runs[0]! + runs[1]! + runs[2]! / 2, unit: total / 7 }
}

function findFinderPatterns(bits: Uint8Array, width: number, height: number): FinderCandidate[] {
  const candidates: FinderCandidate[] = []
  const step = Math.max(1, Math.floor(Math.min(width, height) / 400))
  for (let y = 0; y < height; y += step) {
    const runs = [0, 0, 0, 0, 0]
    let state = 0
    const consider = (xEnd: number) => {
      if (!finderRatioMatches(runs)) return
      const total = runs.reduce((sum, value) => sum + value, 0)
      const centerX = xEnd - runs[4]! - runs[3]! - runs[2]! / 2
      const verticalCheck = crossCheck(bits, width, height, Math.round(centerX), y, true, total)
      if (!verticalCheck) return
      const horizontalCheck = crossCheck(bits, width, height, Math.round(centerX), Math.round(verticalCheck.center), false, total)
      if (!horizontalCheck) return
      const moduleSize = (verticalCheck.unit + horizontalCheck.unit) / 2
      const center = { x: horizontalCheck.center, y: verticalCheck.center }
      const existing = candidates.find((candidate) => Math.abs(candidate.x - center.x) <= moduleSize * 2 && Math.abs(candidate.y - center.y) <= moduleSize * 2)
      if (existing) {
        existing.x = (existing.x * existing.hits + center.x) / (existing.hits + 1)
        existing.y = (existing.y * existing.hits + center.y) / (existing.hits + 1)
        existing.moduleSize = (existing.moduleSize * existing.hits + moduleSize) / (existing.hits + 1)
        existing.hits += 1
      } else candidates.push({ ...center, moduleSize, hits: 1 })
    }
    for (let x = 0; x < width; x += 1) {
      const dark = bits[y * width + x] === 1
      if (dark === (state % 2 === 0)) {
        runs[state] += 1
        continue
      }
      if (state === 4) {
        consider(x)
        runs[0] = runs[2]!; runs[1] = runs[3]!; runs[2] = runs[4]!; runs[3] = 1; runs[4] = 0
        state = 3
      } else {
        state += 1
        runs[state] = 1
      }
    }
    if (state === 4) consider(width)
  }
  return candidates.filter((candidate) => candidate.hits >= 2).sort((left, right) => right.hits - left.hits)
}

function distance(left: Point, right: Point): number {
  return Math.hypot(left.x - right.x, left.y - right.y)
}

/** Orders three finder centers as top-left, top-right, bottom-left using the right angle and cross product. */
function orderFinders(points: FinderCandidate[]): { topLeft: FinderCandidate; topRight: FinderCandidate; bottomLeft: FinderCandidate } {
  const [a, b, c] = points as [FinderCandidate, FinderCandidate, FinderCandidate]
  const ab = distance(a, b); const bc = distance(b, c); const ac = distance(a, c)
  let topLeft: FinderCandidate; let second: FinderCandidate; let third: FinderCandidate
  if (bc >= ab && bc >= ac) { topLeft = a; second = b; third = c }
  else if (ac >= ab && ac >= bc) { topLeft = b; second = a; third = c }
  else { topLeft = c; second = a; third = b }
  const cross = (second.x - topLeft.x) * (third.y - topLeft.y) - (second.y - topLeft.y) * (third.x - topLeft.x)
  return cross > 0 ? { topLeft, topRight: second, bottomLeft: third } : { topLeft, topRight: third, bottomLeft: second }
}

type Perspective = [number, number, number, number, number, number, number, number, number]

function squareToQuadrilateral(p0: Point, p1: Point, p2: Point, p3: Point): Perspective {
  const dx3 = p0.x - p1.x + p2.x - p3.x
  const dy3 = p0.y - p1.y + p2.y - p3.y
  if (dx3 === 0 && dy3 === 0) return [p1.x - p0.x, p2.x - p1.x, p0.x, p1.y - p0.y, p2.y - p1.y, p0.y, 0, 0, 1]
  const dx1 = p1.x - p2.x; const dx2 = p3.x - p2.x; const dy1 = p1.y - p2.y; const dy2 = p3.y - p2.y
  const denominator = dx1 * dy2 - dx2 * dy1
  const a13 = (dx3 * dy2 - dx2 * dy3) / denominator
  const a23 = (dx1 * dy3 - dx3 * dy1) / denominator
  return [p1.x - p0.x + a13 * p1.x, p3.x - p0.x + a23 * p3.x, p0.x, p1.y - p0.y + a13 * p1.y, p3.y - p0.y + a23 * p3.y, p0.y, a13, a23, 1]
}

function quadrilateralToSquare(p0: Point, p1: Point, p2: Point, p3: Point): Perspective {
  const [a11, a21, a31, a12, a22, a32, a13, a23, a33] = squareToQuadrilateral(p0, p1, p2, p3)
  return [a22 * a33 - a23 * a32, a23 * a31 - a21 * a33, a21 * a32 - a22 * a31, a13 * a32 - a12 * a33, a11 * a33 - a13 * a31, a12 * a31 - a11 * a32, a12 * a23 - a13 * a22, a13 * a21 - a11 * a23, a11 * a22 - a12 * a21]
}

function multiply(left: Perspective, right: Perspective): Perspective {
  const result = new Array<number>(9).fill(0) as unknown as Perspective
  for (let row = 0; row < 3; row += 1) for (let column = 0; column < 3; column += 1) {
    let sum = 0
    for (let inner = 0; inner < 3; inner += 1) sum += left[row * 3 + inner]! * right[inner * 3 + column]!
    result[row * 3 + column] = sum
  }
  return result
}

function project(transform: Perspective, x: number, y: number): Point {
  const denominator = transform[6] * x + transform[7] * y + transform[8]
  return { x: (transform[0] * x + transform[1] * y + transform[2]) / denominator, y: (transform[3] * x + transform[4] * y + transform[5]) / denominator }
}

function gridTransform(dimension: number, topLeft: Point, topRight: Point, bottomLeft: Point, bottomRight: Point, bottomRightModule: number): Perspective {
  // Map grid coordinates -> unit square -> image coordinates.
  const gridToUnit = quadrilateralToSquare({ x: 3.5, y: 3.5 }, { x: dimension - 3.5, y: 3.5 }, { x: bottomRightModule, y: bottomRightModule }, { x: 3.5, y: dimension - 3.5 })
  const unitToImage = squareToQuadrilateral(topLeft, topRight, bottomRight, bottomLeft)
  return multiply(unitToImage, gridToUnit)
}

function findAlignmentCenter(bits: Uint8Array, width: number, height: number, estimate: Point, moduleSize: number): Point | null {
  const radius = Math.max(3, Math.round(moduleSize * 5))
  const dark = (x: number, y: number) => x >= 0 && y >= 0 && x < width && y < height && bits[y * width + x] === 1
  const x0 = Math.round(estimate.x); const y0 = Math.round(estimate.y)
  let best: { point: Point; score: number } | null = null
  for (let dy = -radius; dy <= radius; dy += 1) for (let dx = -radius; dx <= radius; dx += 1) {
    const x = x0 + dx; const y = y0 + dy
    if (!dark(x, y)) continue
    // Run lengths through this pixel: expect dark 1, light 1, dark 1 on each side.
    let left = 0; while (dark(x - left - 1, y) && left < moduleSize * 2) left += 1
    let right = 0; while (dark(x + right + 1, y) && right < moduleSize * 2) right += 1
    let up = 0; while (dark(x, y - up - 1) && up < moduleSize * 2) up += 1
    let down = 0; while (dark(x, y + down + 1) && down < moduleSize * 2) down += 1
    const horizontal = left + right + 1; const vertical = up + down + 1
    if (Math.abs(horizontal - moduleSize) > moduleSize * 0.6 || Math.abs(vertical - moduleSize) > moduleSize * 0.6) continue
    const ring = [Math.round(moduleSize), -Math.round(moduleSize)].every((offset) => !dark(x + offset, y) && !dark(x, y + offset))
      && [Math.round(moduleSize * 2), -Math.round(moduleSize * 2)].every((offset) => dark(x + offset, y) && dark(x, y + offset))
    if (!ring) continue
    const centerX = x + (right - left) / 2; const centerY = y + (down - up) / 2
    const score = Math.hypot(centerX - estimate.x, centerY - estimate.y)
    if (!best || score < best.score) best = { point: { x: centerX, y: centerY }, score }
  }
  return best?.point ?? null
}

/** Finds and decodes one QR symbol in a grayscale bitmap (camera frame or image). */
export function decodeQrImage(image: GrayscaleImage): QrLocated {
  if (image.width < 21 || image.height < 21) throw new Error('Image is too small')
  const bits = binarize(image)
  const finders = findFinderPatterns(bits, image.width, image.height)
  if (finders.length < 3) throw new Error('QR finder patterns were not found')
  let lastError: Error | null = null
  const limit = Math.min(finders.length, 6)
  for (let i = 0; i < limit; i += 1) for (let j = i + 1; j < limit; j += 1) for (let k = j + 1; k < limit; k += 1) {
    const trio = [finders[i]!, finders[j]!, finders[k]!]
    const moduleSize = (trio[0]!.moduleSize + trio[1]!.moduleSize + trio[2]!.moduleSize) / 3
    if (trio.some((candidate) => Math.abs(candidate.moduleSize - moduleSize) > moduleSize * 0.5)) continue
    try {
      const { topLeft, topRight, bottomLeft } = orderFinders(trio)
      const top = distance(topLeft, topRight) / moduleSize
      const left = distance(topLeft, bottomLeft) / moduleSize
      if (Math.abs(top - left) > Math.max(top, left) * 0.25) throw new Error('Finder geometry is not square')
      let dimension = Math.round((top + left) / 2) + 7
      dimension = Math.max(21, Math.min(177, dimension - ((dimension - 1) % 4) + (((dimension - 1) % 4) >= 2 ? 4 : 0)))
      const version = (dimension - 17) / 4
      const naive = { x: topRight.x + bottomLeft.x - topLeft.x, y: topRight.y + bottomLeft.y - topLeft.y }
      let bottomRight: Point = naive
      let bottomRightModule = dimension - 3.5
      if (version >= 2) {
        const alignmentModule = dimension - 6.5
        const affine = squareToQuadrilateral(topLeft, topRight, naive, bottomLeft)
        const unit = (alignmentModule - 3.5) / (dimension - 7)
        const estimate = project(affine, unit, unit)
        const found = findAlignmentCenter(bits, image.width, image.height, estimate, moduleSize)
        if (found) { bottomRight = found; bottomRightModule = alignmentModule }
      }
      const transform = gridTransform(dimension, topLeft, topRight, bottomLeft, bottomRight, bottomRightModule)
      const sample = (): boolean[][] => Array.from({ length: dimension }, (_, y) => Array.from({ length: dimension }, (_, x) => {
        const point = project(transform, x + 0.5, y + 0.5)
        const px = Math.floor(point.x); const py = Math.floor(point.y)
        if (px < 0 || py < 0 || px >= image.width || py >= image.height) return false
        return bits[py * image.width + px] === 1
      }))
      const decoded = decodeQrMatrix(sample())
      const corner = (x: number, y: number) => project(transform, x, y)
      return { ...decoded, corners: [corner(0, 0), corner(dimension, 0), corner(dimension, dimension), corner(0, dimension)] }
    } catch (error) {
      lastError = error instanceof Error ? error : new Error(String(error))
    }
  }
  throw lastError ?? new Error('QR symbol could not be decoded')
}

/** Converts RGBA pixels (for example from `CanvasRenderingContext2D.getImageData`) into luminance. */
export function rgbaToGrayscale(data: Uint8ClampedArray | Uint8Array, width: number, height: number): GrayscaleImage {
  const result = new Uint8Array(width * height)
  for (let index = 0; index < width * height; index += 1) {
    const offset = index * 4
    result[index] = (data[offset]! * 77 + data[offset + 1]! * 151 + data[offset + 2]! * 28) >>> 8
  }
  return { width, height, data: result }
}
