// Test-only helpers: build the vendors' export files as real bytes, write them to disk and read them back.
// Imported by *.test.ts only; nothing in the app imports this module.
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const encoder = new TextEncoder()

function crc32(bytes: Uint8Array): number {
  let value = 0xffffffff
  for (const byte of bytes) {
    value ^= byte
    for (let bit = 0; bit < 8; bit += 1) value = (value >>> 1) ^ (value & 1 ? 0xedb88320 : 0)
  }
  return (value ^ 0xffffffff) >>> 0
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((total, part) => total + part.byteLength, 0))
  let offset = 0
  for (const part of parts) { result.set(part, offset); offset += part.byteLength }
  return result
}

/** A stored (uncompressed) ZIP, the way Proton Pass writes its archive; deflate when asked (Dashlane's ZIP). */
export async function makeZip(entries: ReadonlyArray<{ name: string; text: string; deflate?: boolean }>): Promise<Uint8Array> {
  const localParts: Uint8Array[] = []
  const centralParts: Uint8Array[] = []
  let localOffset = 0
  for (const entry of entries) {
    const name = encoder.encode(entry.name)
    const bytes = encoder.encode(entry.text)
    const compressed = entry.deflate
      ? new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate-raw'))).arrayBuffer())
      : bytes
    const method = entry.deflate ? 8 : 0
    const checksum = crc32(bytes)
    const local = new Uint8Array(30 + name.byteLength)
    const localView = new DataView(local.buffer)
    localView.setUint32(0, 0x04034b50, true)
    localView.setUint16(4, 20, true)
    localView.setUint16(6, 0x0800, true)
    localView.setUint16(8, method, true)
    localView.setUint32(14, checksum, true)
    localView.setUint32(18, compressed.byteLength, true)
    localView.setUint32(22, bytes.byteLength, true)
    localView.setUint16(26, name.byteLength, true)
    local.set(name, 30)
    localParts.push(local, compressed)
    const central = new Uint8Array(46 + name.byteLength)
    const centralView = new DataView(central.buffer)
    centralView.setUint32(0, 0x02014b50, true)
    centralView.setUint16(4, 20, true)
    centralView.setUint16(6, 20, true)
    centralView.setUint16(8, 0x0800, true)
    centralView.setUint16(10, method, true)
    centralView.setUint32(16, checksum, true)
    centralView.setUint32(20, compressed.byteLength, true)
    centralView.setUint32(24, bytes.byteLength, true)
    centralView.setUint16(28, name.byteLength, true)
    centralView.setUint32(42, localOffset, true)
    central.set(name, 46)
    centralParts.push(central)
    localOffset += local.byteLength + compressed.byteLength
  }
  const central = concat(centralParts)
  const end = new Uint8Array(22)
  const endView = new DataView(end.buffer)
  endView.setUint32(0, 0x06054b50, true)
  endView.setUint16(8, entries.length, true)
  endView.setUint16(10, entries.length, true)
  endView.setUint32(12, central.byteLength, true)
  endView.setUint32(16, localOffset, true)
  return concat([...localParts, central, end])
}

/** Writes the export to a real temporary file, reads it back as the browser would hand it over, then deletes it. */
export async function throughFile(name: string, content: string | Uint8Array): Promise<File> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-export-'))
  const path = join(directory, name)
  try {
    await writeFile(path, content)
    return new File([await readFile(path)], name)
  } finally {
    await rm(directory, { recursive: true })
  }
}

/** One CSV line with RFC 4180 quoting. */
export function csvLine(cells: readonly string[]): string {
  return cells.map((cell) => /[",\r\n]/.test(cell) ? `"${cell.replace(/"/g, '""')}"` : cell).join(',')
}
