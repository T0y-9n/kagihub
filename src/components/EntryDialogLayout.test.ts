import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

describe('項目の編集の窓のワンタイムの行', () => {
  it('形式の選択が .form-grid select の幅 100% に負けず、内容の幅にとどまる', () => {
    // `.form-grid select` (0,1,1) set width:100% and beat `.totp-encoder-select` (0,1,0), so the
    // encoder select took the whole row, crushed the secret field to 45px and pushed the QR button out.
    const css = readFileSync(new URL('../App.css', import.meta.url), 'utf8')
    expect(css).toMatch(/\.form-grid \.password-input-row \.totp-encoder-select\s*\{[^}]*width:\s*auto/u)
  })
})
