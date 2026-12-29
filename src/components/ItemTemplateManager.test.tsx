import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { templateInputFromEntry, upsertItemTemplate } from '../features/vault/itemTemplates'
import { draftToEntry } from '../features/vault/entryDraft'
import { ItemTemplateManager, templateDraftChanged } from './ItemTemplateManager'

it('型の名前・図柄・基の種類・欄の定義を登録窓の小窓で直せる', () => {
  const records = upsertItemTemplate([], {
    id: crypto.randomUUID(), name: '取引先ポータル', icon: 'building', baseKind: 'login',
    fields: [{ id: crypto.randomUUID(), label: '事業所番号', type: 'number', sensitive: false, autofill: true }],
  }, new Date().toISOString())
  const hidden = crypto.randomUUID()
  const password = ''
  const entry = draftToEntry({
    kind: 'login', title: '取引先', url: 'https://portal.example.test', username: '', password, parentId: null,
    additionalFields: [{ id: crypto.randomUUID(), label: '担当者の鍵', purpose: 'secret', value: hidden, sensitive: true, autofill: false }],
    description: '', environment: 'customer', ownerLabel: '', tags: '', favorite: false, space: 'shared',
  })
  const html = renderToStaticMarkup(<ItemTemplateManager space="shared" records={records} initial={templateInputFromEntry(entry)} />)

  expect(html).toContain('共有の型')
  expect(html).toContain('型の名前')
  expect(html).toContain('図柄')
  expect(html).toContain('基にする項目')
  expect(html).toContain('欄を足す')
  expect(html).toContain('型を保存')
  expect(html).toContain('担当者の鍵')
  expect(html).not.toContain(hidden)
})

it('書きかけの型だけを、捨てる前に聞く対象にする', () => {
  const saved = { id: crypto.randomUUID(), name: '取引先ポータル', icon: 'building' as const, baseKind: 'login' as const,
    fields: [{ id: crypto.randomUUID(), label: '事業所番号', type: 'number' as const, sensitive: false, autofill: true }] }
  expect(templateDraftChanged(saved, structuredClone(saved))).toBe(false)
  expect(templateDraftChanged(saved, { ...saved, name: '取引先' })).toBe(true)
  expect(templateDraftChanged(saved, { ...saved, fields: [{ ...saved.fields[0]!, sensitive: true }] })).toBe(true)
  expect(templateDraftChanged(saved, { ...saved, fields: [] })).toBe(true)
})
