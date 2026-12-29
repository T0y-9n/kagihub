import { describe, expect, it } from 'vitest'
import { reconcileListSelection, selectionAfterArchiveToggle, selectionAfterDuplicateMerge, selectionAfterListChoice, selectionAfterTreeChoice, updateListSelection } from './selection'

describe('selectionAfterTreeChoice', () => {
  // The defect: the folder became the tree cursor while the detail pane kept the previous login,
  // so "Delete" offered to delete that login and the folder could not be deleted from the tree at all.
  it('makes a chosen folder the subject of the detail pane, not just the tree cursor', () => {
    expect(selectionAfterTreeChoice('folder-1', 'group')).toEqual({ selectedId: 'folder-1', detailId: 'folder-1', mobileView: 'list' })
  })

  it('opens a chosen login in the detail pane', () => {
    expect(selectionAfterTreeChoice('login-1', 'login')).toEqual({ selectedId: 'login-1', detailId: 'login-1', mobileView: 'detail' })
  })

  it('treats an unknown node as a folder rather than leaving the old detail in place', () => {
    expect(selectionAfterTreeChoice('gone', undefined)).toEqual({ selectedId: 'gone', detailId: 'gone', mobileView: 'list' })
  })
})

describe('selectionAfterListChoice', () => {
  it('steps into a folder', () => {
    expect(selectionAfterListChoice('folder-2', 'group', 'folder-1')).toEqual({ selectedId: 'folder-2', detailId: 'folder-2', mobileView: 'list' })
  })

  it('leaves the tree where it is when a login is opened', () => {
    expect(selectionAfterListChoice('login-2', 'login', 'folder-1')).toEqual({ selectedId: 'folder-1', detailId: 'login-2', mobileView: 'detail' })
  })
})

describe('the two panes agree', () => {
  it('selects the same folder whichever pane it was chosen in', () => {
    const fromTree = selectionAfterTreeChoice('folder-1', 'group')
    const fromList = selectionAfterListChoice('folder-1', 'group', null)
    expect(fromTree).toEqual(fromList)
  })
})

describe('archiving or restoring the open item', () => {
  it('keeps the person in the folder they were in and only closes the moved item', () => {
    expect(selectionAfterArchiveToggle({ selectedId: 'folder', detailId: 'login', mobileView: 'detail' }, 'login', 'folder'))
      .toEqual({ selectedId: 'folder', detailId: null, mobileView: 'list' })
  })

  it('moves the tree cursor to the parent when the moved item itself was the cursor', () => {
    expect(selectionAfterArchiveToggle({ selectedId: 'login', detailId: 'login', mobileView: 'detail' }, 'login', 'folder'))
      .toEqual({ selectedId: 'folder', detailId: null, mobileView: 'list' })
  })
})

describe('selectionAfterDuplicateMerge', () => {
  it('反対側の空間を表示中なら、同じIDの項目を削除しても選択を動かさない', () => {
    const current = { selectedId: 'same-id', detailId: 'same-id', mobileView: 'detail' as const }
    expect(selectionAfterDuplicateMerge(current, 'personal', 'shared', 'keeper', null, ['same-id'])).toEqual(current)
  })

  it('表示中の空間で消した項目だけを、残した項目へ移す', () => {
    const current = { selectedId: 'remove', detailId: 'remove', mobileView: 'detail' as const }
    expect(selectionAfterDuplicateMerge(current, 'personal', 'personal', 'keeper', 'folder', ['remove'])).toEqual({
      selectedId: 'folder', detailId: 'keeper', mobileView: 'detail',
    })
  })
})

describe('multiple list selection', () => {
  const order = ['first', 'second', 'third', 'fourth']

  it('adds and removes individual rows with Ctrl or Cmd', () => {
    let state = updateListSelection({ ids: [], anchorId: null }, order, 'second', { toggle: true, range: false })
    state = updateListSelection(state, order, 'fourth', { toggle: true, range: false })
    expect(state).toEqual({ ids: ['second', 'fourth'], anchorId: 'fourth' })

    state = updateListSelection(state, order, 'second', { toggle: true, range: false })
    expect(state).toEqual({ ids: ['fourth'], anchorId: 'fourth' })
  })

  it('selects the visible range from the last anchor with Shift', () => {
    const anchored = updateListSelection({ ids: [], anchorId: null }, order, 'second', { toggle: false, range: false })
    const ranged = updateListSelection(anchored, order, 'fourth', { toggle: false, range: true })
    expect(ranged).toEqual({ ids: ['second', 'third', 'fourth'], anchorId: 'second' })
  })

  it('drops rows removed or moved away by an external vault update', () => {
    expect(reconcileListSelection({ ids: ['gone', 'second'], anchorId: 'gone' }, order)).toEqual({ ids: ['second'], anchorId: 'second' })
    expect(reconcileListSelection({ ids: ['gone'], anchorId: 'gone' }, order)).toEqual({ ids: [], anchorId: null })
  })
})
