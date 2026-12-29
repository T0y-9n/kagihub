import { describe, expect, it } from 'vitest'
import { rowsStillThere } from './breachedStillThere'

describe('breach results after the vault changed', () => {
  it('drops rows whose entry was merged or deleted since the check', () => {
    const rows = [{ space: 'personal' as const, id: 'a' }, { space: 'shared' as const, id: 'a' }]
    expect(rowsStillThere(rows, [{ space: 'shared', id: 'a' }])).toEqual([rows[1]])
    expect(rowsStillThere(undefined, [])).toEqual([])
  })
})
