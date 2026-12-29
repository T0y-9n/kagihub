import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { DEFAULT_KEYBOARD_SHORTCUTS, saveKeyboardShortcuts } from '../features/shortcuts/keyboardShortcuts'
import { dialogFocusLoopTarget } from './dialogFocus'
import { KeyboardShortcutsDialog } from './KeyboardShortcutsDialog'

function textContent(markup: string): string {
  return markup.replace(/<[^>]*>/g, '').replaceAll('&amp;', '&').replaceAll('&#x2F;', '/').trim()
}

function getByRole(markup: string, role: 'button' | 'dialog', name: string): string {
  const tags = role === 'button'
    ? [...markup.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/g)].map(match => ({ attributes: match[1] ?? '', content: match[2] ?? '', tag: match[0] }))
    : [...markup.matchAll(/<([a-z]+)\b([^>]*\brole="dialog"[^>]*)>([\s\S]*?)<\/\1>/g)].map(match => ({ attributes: match[2] ?? '', content: match[3] ?? '', tag: match[0] }))
  const found = tags.find(({ attributes, content }) => {
    const aria = attributes.match(/aria-label="([^"]+)"/)?.[1]
    const labelledBy = attributes.match(/aria-labelledby="([^"]+)"/)?.[1]
    const label = labelledBy
      ? textContent(markup.match(new RegExp(`<[^>]+id="${labelledBy}"[^>]*>([\\s\\S]*?)<\\/[^>]+>`))?.[1] ?? '')
      : aria ?? textContent(content)
    return label === name
  })
  if (!found) throw new Error(`${role}「${name}」が見つかりません。`)
  return found.tag
}

describe('KeyboardShortcutsDialog', () => {
  it('exposes the dialog and every repeated action button by role and unique name', () => {
    const markup = renderToStaticMarkup(<KeyboardShortcutsDialog
      shortcuts={DEFAULT_KEYBOARD_SHORTCUTS}
      onChange={saveKeyboardShortcuts}
      onClose={console.clear}
    />)

    expect(getByRole(markup, 'dialog', 'キーボードの近道')).toContain('Ctrl / Cmd + F')
    expect(getByRole(markup, 'button', '検索欄へ移動の近道を変える')).toContain('変える')
    expect(getByRole(markup, 'button', '検索欄へ移動の近道を既定に戻す')).toContain('既定に戻す')
    expect(getByRole(markup, 'button', 'すべての近道を既定に戻す')).toContain('すべて既定に戻す')
    expect(getByRole(markup, 'dialog', 'キーボードの近道')).toContain('検索の絞り込み')
    expect(getByRole(markup, 'dialog', 'キーボードの近道')).toContain('tag:')
    expect(getByRole(markup, 'dialog', 'キーボードの近道')).toContain('has:attachment')
  })

  it('loops Tab from the last control to the first and Shift+Tab back to the last', () => {
    expect(dialogFocusLoopTarget(3, 4, false)).toBe(0)
    expect(dialogFocusLoopTarget(0, 4, true)).toBe(3)
    expect(dialogFocusLoopTarget(1, 4, false)).toBeNull()
  })
})
