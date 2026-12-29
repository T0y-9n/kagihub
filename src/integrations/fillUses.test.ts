import { describe, expect, it } from 'vitest'
import { parseFillUses } from './browserExtension'

describe('fill uses reported by the browser extension', () => {
  it('keeps well-formed item ids with valid instants only', () => {
    const id = crypto.randomUUID()
    const at = new Date().toISOString()
    expect(parseFillUses({ ok: true, uses: [{ id, at }, { id: '', at }, { id: 'x', at: 'no' }, 'junk', { id: 3, at }] }))
      .toEqual([{ id, at }])
  })

  it('reads a failed or malformed reply as no uses', () => {
    expect(parseFillUses({ ok: false })).toEqual([])
    expect(parseFillUses(null)).toEqual([])
    expect(parseFillUses({ ok: true, uses: 'x' })).toEqual([])
  })
})

describe('the vault app takes the extension fill uses', () => {
  it('pulls them while unlocked and records each with the instant the extension saw', async () => {
    const { readFileSync } = await import('node:fs')
    const app = readFileSync(new URL('../App.tsx', import.meta.url), 'utf8')
    expect(app).toMatch(/const uses = await pullFillUses\(\)/)
    expect(app).toMatch(/for \(const use of uses\) recentUseRef\.current = recordRecentUse\(recentUseRef\.current, use\.id, use\.at\)/)
  })
})
