import { readdirSync, readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

const folder = new URL('./', import.meta.url)
const files = readdirSync(folder).filter((name) => name.endsWith('.tsx') && !name.includes('.test.'))
const read = (name: string) => readFileSync(new URL(name, folder), 'utf8')

describe('dialogs drawn over the app', () => {
  it('are all announced as dialogs, so Tab stays inside and shortcuts leave the app behind alone', () => {
    const missing = files.flatMap((name) => [...read(name).matchAll(/<(?:section|form|div)\b[^>]*className="modal(?: [^"]*)?"[^>]*>/g)]
      .filter(([tag]) => !/role="(?:alert)?dialog"/.test(tag) || !tag.includes('aria-modal="true"'))
      .map(([tag]) => `${name}: ${tag.slice(0, 90)}`))
    expect(missing).toEqual([])
  })
})
