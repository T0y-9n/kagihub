import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { PasswordGenerator } from './PasswordGenerator'

describe('PasswordGenerator site rules', () => {
  it('URL に対応する既知サイト規則と生成操作を表示する', () => {
    const markup = renderToStaticMarkup(<PasswordGenerator currentPassword="" url="https://signin.access.service.gov.uk/start"
      onUse={() => undefined} onClose={() => undefined} />)
    expect(markup).toContain('このサイトの規則:')
    expect(markup).toContain('minlength: 10')
    expect(markup).toContain('この規則で作る')
  })
})
