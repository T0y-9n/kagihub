import { expect, it } from 'vitest'
import { isBulkSelectionEscape, quickActionsLabel } from './quick_action_state'

it('uses Escape only to leave a multiple selection', () => {
  expect(isBulkSelectionEscape('Escape', 2)).toBe(true)
  expect(isBulkSelectionEscape('Escape', 1)).toBe(false)
  expect(isBulkSelectionEscape('Enter', 2)).toBe(false)
})

it('names the quick actions for the state a person is operating', () => {
  expect(quickActionsLabel(2)).toBe('選択中の項目の一括操作')
  expect(quickActionsLabel(1)).toBe('その他の操作')
})
