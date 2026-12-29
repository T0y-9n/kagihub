import { expect, it } from 'vitest'
import { changedWhileEditing, draftToEntry } from './entryDraft'

const opened = draftToEntry({
  kind: 'login', title: 'Item', url: '', username: 'here', password: '', parentId: null, space: 'personal', tags: '',
  description: '', environment: 'other', ownerLabel: '', favorite: false,
})

it('sees what another device changed in the item while its form was open', () => {
  expect(changedWhileEditing(opened, { ...opened, description: 'written on the other device', updatedAt: '2027-01-01T00:00:00.000Z' })).toBe(true)
  expect(changedWhileEditing(opened, { ...opened, fields: opened.fields.map(field => ({ ...field, value: 'other' })) })).toBe(true)
})

it('does not take a mere use of the item, or the same content read again, for a change', () => {
  expect(changedWhileEditing(opened, structuredClone(opened))).toBe(false)
  expect(changedWhileEditing(opened, { ...opened, lastUsedAt: '2027-01-01T00:00:00.000Z', updatedAt: '2027-01-01T00:00:00.000Z' })).toBe(false)
  expect(changedWhileEditing(undefined, opened)).toBe(false)
})
