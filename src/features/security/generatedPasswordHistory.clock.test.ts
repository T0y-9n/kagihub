import { expect, it } from 'vitest'
import { appendGeneratedPasswordHistory, generatedPasswordHistorySettings } from './generatedPasswordHistory'

it('keeps a password made on a device whose clock runs ahead', () => {
  const now = new Date('2026-12-10T00:00:00.000Z')
  const ahead = { id: 'a', value: crypto.randomUUID(), generatedAt: '2026-12-10T00:02:00.000Z' }
  const here = { id: 'b', value: crypto.randomUUID(), generatedAt: now.toISOString() }
  expect(appendGeneratedPasswordHistory(generatedPasswordHistorySettings([ahead]), here, now).map(item => item.id)).toEqual(['a', 'b'])
})
