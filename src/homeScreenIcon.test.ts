import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

// iPhone's "Add to Home Screen" ignores the SVG icons in the web manifest and reads <link rel="apple-touch-icon">
// (a PNG). Without it the home screen shows a shrunken screenshot of the page instead of the Key Vault icon.
const root = resolve(import.meta.dirname, '..')

describe('home screen icon for iPhone', () => {
  it('links a 180x180 PNG that the offline cache also keeps', () => {
    const html = readFileSync(resolve(root, 'index.html'), 'utf8')
    expect(html).toMatch(/<link rel="apple-touch-icon" href="\/apple-touch-icon\.png" \/>/)

    const png = readFileSync(resolve(root, 'public/apple-touch-icon.png'))
    expect([...png.subarray(0, 8)]).toEqual([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
    // IHDR width and height (big-endian) right after the 8-byte signature and the 8-byte chunk header.
    expect(png.readUInt32BE(16)).toBe(180)
    expect(png.readUInt32BE(20)).toBe(180)

    const viteConfig = readFileSync(resolve(root, 'vite.config.ts'), 'utf8')
    expect(viteConfig).toMatch(/includeAssets: \[[^\]]*'apple-touch-icon\.png'/)
  })
})
