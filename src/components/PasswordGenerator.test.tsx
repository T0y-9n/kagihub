import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, test } from 'vitest'
import {
  addPasswordGeneratorProfile,
  createDefaultPasswordGeneratorProfileState,
  deletePasswordGeneratorProfile,
  renamePasswordGeneratorProfile,
  setDefaultPasswordGeneratorProfile,
  STANDARD_GENERATOR_SETTINGS,
} from '../features/security/passwordGeneratorProfiles'
import { PasswordGenerator } from './PasswordGenerator'
import { PasswordGeneratorProfileDialog, PasswordGeneratorProfileSaveDialog } from './PasswordGeneratorProfileDialog'

function accessibleName(markup: string): string {
  const labelled = markup.match(/aria-label="([^"]+)"/i)?.[1]
  if (labelled) return labelled
  return markup.replace(/<[^>]+>/g, '').replace(/&[^;]+;/g, ' ').replace(/\s+/g, ' ').trim()
}

function getByRole(markup: string, role: 'button' | 'combobox' | 'dialog', name: RegExp): string {
  const tag = role === 'button' ? 'button' : role === 'combobox' ? 'select' : '[a-z][a-z0-9]*'
  const roleAttribute = role === 'dialog' ? `[^>]*role="${role}"` : `[^>]*?(?:role="${role}")?`
  const matches = [...markup.matchAll(new RegExp(`<(${tag})\\b${roleAttribute}[^>]*>[\\s\\S]*?<\\/\\1>`, 'gi'))]
    .map(match => match[0]).filter(match => role !== 'dialog' || match.includes('role="dialog"'))
  const found = matches.find(match => name.test(accessibleName(match)))
  if (!found) throw new Error(`role=${role} name=${name} was not found`)
  return found
}

describe('PasswordGenerator profiles', () => {
  test('shows the compact profile controls by role and readable name', () => {
    const markup = renderToStaticMarkup(<PasswordGenerator currentPassword="" onUse={encodeURIComponent} onClose={console.clear} />)

    expect(getByRole(markup, 'combobox', /^生成の型$/)).toContain('標準')
    expect(getByRole(markup, 'button', /^型として残す$/)).toBeTruthy()
    expect(getByRole(markup, 'button', /^型を管理$/)).toBeTruthy()
  })

  test('gives the management dialog and each profile action a unique role name', () => {
    const id = crypto.randomUUID()
    const state = addPasswordGeneratorProfile(createDefaultPasswordGeneratorProfileState(), '仕事用', STANDARD_GENERATOR_SETTINGS, id)
    const markup = renderToStaticMarkup(<PasswordGeneratorProfileDialog state={state}
      onRename={renamePasswordGeneratorProfile.bind(null, state)}
      onDelete={deletePasswordGeneratorProfile.bind(null, state)}
      onSetDefault={setDefaultPasswordGeneratorProfile.bind(null, state)}
      onClose={console.clear} />)

    expect(getByRole(markup, 'dialog', /^生成の型を管理$/)).toBeTruthy()
    expect(getByRole(markup, 'button', /^「仕事用」を既定にする$/)).toBeTruthy()
    expect(getByRole(markup, 'button', /^「仕事用」を削除$/)).toBeTruthy()
    expect(markup).toContain('標準は名前を変えたり削除したりできません')
  })

  test('does not nest a form inside the entry form when saving a profile', () => {
    const markup = renderToStaticMarkup(<PasswordGeneratorProfileSaveDialog onSave={String} onClose={console.clear} />)
    const dialog = getByRole(markup, 'dialog', /^生成の型として残す$/)

    expect(dialog).not.toContain('<form')
    expect(getByRole(dialog, 'button', /^この名前で残す$/)).toContain('type="button"')
  })
})

describe('PasswordGenerator strength', () => {
  test('shows the bits of the standard character password and names the vertical bar as a look-alike', () => {
    const markup = renderToStaticMarkup(<PasswordGenerator currentPassword="" onUse={encodeURIComponent} onClose={console.clear} />)

    expect(markup).toMatch(/約\d+ビット・20文字/)
    expect(markup).toContain('1/I/l/|')
  })
})

describe('PasswordGenerator list of passwords', () => {
  test('folds "make several" inside the generator with a 2 to 100 count and no list until asked', () => {
    const markup = renderToStaticMarkup(<PasswordGenerator currentPassword="" onUse={encodeURIComponent} onClose={console.clear} />)
    const folded = markup.match(/<details class="generator-list"[\s\S]*?<\/details>/)?.[0]

    expect(folded).toBeTruthy()
    expect(folded).not.toMatch(/<details[^>]*\bopen\b/)
    expect(folded).toContain('<summary>まとめて作る</summary>')
    expect(folded).toMatch(/<input[^>]*type="number"[^>]*min="2"[^>]*max="100"/)
    expect(getByRole(folded!, 'button', /^一覧を作る$/)).toContain('type="button"')
    expect(folded).not.toContain('<ol')
  })

  test('offers no copy-all and no save-to-file for the list', () => {
    const markup = renderToStaticMarkup(<PasswordGenerator currentPassword="" onUse={encodeURIComponent} onClose={console.clear} />)

    expect(markup).not.toMatch(/すべて(を)?写す|全部(を)?写す|まとめて写す/)
    expect(markup).not.toMatch(/ファイルに保存|書き出す/)
  })
})
