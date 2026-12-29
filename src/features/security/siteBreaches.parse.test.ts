import { expect, it } from 'vitest'
import { parseBreachList } from './siteBreaches'

it('skips a breach without a name, which would share one empty key with every other', () => {
  const breach = { Title: 'Example', Domain: 'example.com', BreachDate: '2026-01-02', AddedDate: '2026-01-03T00:00:00Z', DataClasses: ['Passwords'] }
  const list = parseBreachList([breach, { ...breach, Name: '' }, { ...breach, Name: ' ' }, { ...breach, Name: 7 }, { ...breach, Name: 'Example' }])
  expect(list.map(item => item.name)).toEqual(['Example'])
})
