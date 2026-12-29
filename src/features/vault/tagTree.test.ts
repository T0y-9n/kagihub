import { describe, expect, it } from 'vitest'
import { filterEntriesByTag, tagPathKey, tagWithin } from './entryTags'
import { filterEntriesBySearch } from './entrySearch'
import { buildTagTree, findTagNode, flattenTagTree, tagAncestorKeys } from './tagTree'
import type { VaultEntry } from './types'

const at = '2026-12-02T06:00:00.000Z'

function item(id: string, tags: string[]): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title: id, url: '', urlRules: [], fields: [], tags, favorite: false,
    description: '', environment: 'other', ownerLabel: '', createdAt: at, updatedAt: at, space: 'personal',
  }
}

describe('nested tags (1Password style "parent/child")', () => {
  it('reads "/" as the separator, ignoring spaces around each part, case and full-width forms', () => {
    expect(tagPathKey(' 仕事 / 顧客 ')).toBe('仕事/顧客')
    expect(tagPathKey('ＷＯＲＫ／Client')).toBe('work/client')
    expect(tagPathKey('仕事//顧客/')).toBe('仕事/顧客')
  })

  it('counts a tag as inside a parent only at a "/" boundary', () => {
    expect(tagWithin('仕事/顧客', '仕事')).toBe(true)
    expect(tagWithin('仕事', '仕事')).toBe(true)
    expect(tagWithin('仕事場', '仕事')).toBe(false)
    expect(tagWithin('仕事', '仕事/顧客')).toBe(false)
  })

  it('builds a tree with parents that exist only as a prefix and counts each item once per node', () => {
    const tree = buildTagTree([
      item('a', ['仕事/顧客', '仕事/社内']),
      item('b', ['仕事/顧客/A社']),
      item('c', ['仕事']),
      item('d', ['個人']),
    ])

    expect(tree.map(node => node.path)).toEqual(['個人', '仕事'])
    const work = findTagNode(tree, '仕事')!
    expect(work).toMatchObject({ name: '仕事', label: '仕事', ownCount: 1, count: 3 })
    expect(work.children.map(node => node.name)).toEqual(['顧客', '社内'])
    const client = findTagNode(tree, ' 仕事 / 顧客 ')!
    expect(client).toMatchObject({ path: '仕事/顧客', ownCount: 1, count: 2 })
    expect(findTagNode(tree, '仕事/顧客/A社')).toMatchObject({ name: 'A社', ownCount: 1, count: 1 })
  })

  it('marks a parent that no item carries by itself as having no label of its own', () => {
    const tree = buildTagTree([item('a', ['仕事/顧客'])])
    expect(tree[0]).toMatchObject({ path: '仕事', ownCount: 0, count: 1 })
    expect(tree[0]!.label).toBeUndefined()
  })

  it('lists the tree depth first, and only the opened parents when asked', () => {
    const tree = buildTagTree([item('a', ['仕事/顧客/A社', '個人'])])
    expect(flattenTagTree(tree).map(row => `${row.depth}:${row.node.name}`)).toEqual(['0:個人', '0:仕事', '1:顧客', '2:A社'])
    expect(flattenTagTree(tree, new Set(['仕事'])).map(row => row.node.name)).toEqual(['個人', '仕事', '顧客'])
  })

  it('names the parents to open so a chosen child tag is visible', () => {
    expect(tagAncestorKeys('仕事/顧客/A社')).toEqual(['仕事', '仕事/顧客'])
    expect(tagAncestorKeys('個人')).toEqual([])
  })

  it('shows the items of the child tags when a parent tag is chosen, but not a longer word', () => {
    const parent = item('parent', ['仕事'])
    const child = item('child', ['仕事/顧客'])
    const grandchild = item('grandchild', ['仕事 / 顧客 / A社'])
    const similar = item('similar', ['仕事場'])

    expect(filterEntriesByTag([parent, child, grandchild, similar], '仕事')).toEqual([parent, child, grandchild])
    expect(filterEntriesByTag([parent, child, grandchild, similar], '仕事/顧客')).toEqual([child, grandchild])
  })

  it('keeps the search term tag: as a part match, so tag:仕事 already finds 仕事/顧客', () => {
    const child = item('child', ['仕事/顧客'])
    const other = item('other', ['個人'])
    expect(filterEntriesBySearch([child, other], 'tag:仕事', [child, other])).toEqual([child])
  })
})
