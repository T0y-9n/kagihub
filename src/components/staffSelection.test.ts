import { describe, expect, it } from 'vitest'
import { keptStaffSelection } from './staffSelection'

const staff = [{ id: 'a', status: 'active' }, { id: 'b', status: 'active' }, { id: 'c', status: 'suspended' }]

describe('staff selection after the list is read again', () => {
  it('keeps the person who was chosen instead of jumping to the first one', () => {
    expect(keptStaffSelection(staff, 'b')).toBe('b')
    expect(keptStaffSelection(staff, 'c')).toBe('c')
  })

  it('starts with the first active person, and drops a person who is gone', () => {
    expect(keptStaffSelection(staff, '')).toBe('a')
    expect(keptStaffSelection([staff[2]!], 'a')).toBe('c')
    expect(keptStaffSelection([], 'a')).toBe('')
  })
})
