import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8')

describe('App.css', () => {
  it('uses only variables that are defined somewhere, or gives a fallback', () => {
    const css = read('./App.css') + read('./index.css')
    const defined = new Set([...(read('../tokens.css') + css).matchAll(/(--[\w-]+)\s*:/g)].map((match) => match[1]))
    // Set by App.tsx as inline styles.
    const inline = new Set([...read('./App.tsx').matchAll(/['"](--[\w-]+)['"]/g)].map((match) => match[1]))
    const missing = [...css.matchAll(/var\((--[\w-]+)\)/g)].map((match) => match[1]!)
      .filter((name) => !defined.has(name) && !inline.has(name))
    expect([...new Set(missing)]).toEqual([])
  })

  it('does not hang a rule on a label that changes with the language', () => {
    const labels = [...read('./App.css').matchAll(/\[aria-label="([^"]*)"\]/g)].map((match) => match[1]!)
    expect(labels.filter((label) => /[^ -~]/.test(label))).toEqual([])
  })
})

describe('App.css reaches people the default look leaves out', () => {
  const css = read('./App.css')
  const blocks = (condition: string) => css.split('@media ').filter((part) => part.startsWith(condition)).join('\n')

  it('draws a focus ring and selected rows when Windows replaces the colours', () => {
    const forced = blocks('(forced-colors: active)')
    expect(forced).toMatch(/:is\(input, select, textarea\):focus-visible[^{]*\{[^}]*outline: 2px solid Highlight !important/)
    for (const selector of ['.entry-card.is-selected', '.tree-row.is-selected', '.generator-strength > span', '.pane-resizer:focus-visible']) expect(forced).toContain(selector)
  })

  it('does not print revealed values from the browser menu, and leaves the print copies alone', () => {
    const print = blocks('print')
    expect(print).toMatch(/body:not\(:has\(> \.emergency-kit-print, > \.item-print\)\)/)
    for (const selector of ['.secret-field .field-value', '.managed-field code', '.large-type-cells', '.generated-value']) expect(print).toContain(selector)
  })

  it('hides the folder tab at the width where the folders are always on screen', () => {
    expect(blocks('(min-width: 32.51rem) and (max-width: 51.25rem)')).toMatch(/\.mobile-nav > button:first-child \{ display: none; \}/)
  })

  it('uses rem for every width condition, so enlarged text switches all layers together', () => {
    expect(css.match(/@media[^{]*width: [\d.]+px/g) ?? []).toEqual([])
  })

  it('has no text below 11px', () => {
    expect(css.match(/font-size: (?:\d|10)(?:\.\d+)?px/g) ?? []).toEqual([])
  })

  it('does not stretch checkboxes to the height of a text field', () => {
    expect(css).not.toMatch(/\.form-grid input(?=[,:\s{])(?!:where| \{ width: auto)/)
  })

  it('gives finger-sized targets to the small controls', () => {
    const coarse = blocks('(pointer: coarse)')
    for (const selector of ['.breadcrumbs button', '.entry-color-swatch > span', '.generator-mode button', '.attachment-button']) expect(coarse).toContain(selector)
  })

  it('tells digits and symbols apart in large type without colour', () => {
    expect(css).toMatch(/data-kind="digit"\] \.large-type-char \{[^}]*text-decoration/)
    expect(css).toMatch(/data-kind="symbol"\] \.large-type-char \{[^}]*text-decoration/)
  })
})
