import { describe, expect, it } from 'vitest'
import { parseMarkdown } from './markdown'

describe('small markdown parser', () => {
  it('reads the supported block and inline forms into a tree', () => {
    const tree = parseMarkdown(`# 大見出し
## 中見出し
### 小見出し
- 箇条書き
1. 番号付き
> 引用

**太字**と*斜体*と\`code\`

\`\`\`
const answer = true
\`\`\`

[資料](https://docs.example.test/guide) と https://plain.example.test/path`)

    expect(tree.map(node => node.type)).toEqual([
      'heading', 'heading', 'heading', 'list', 'list', 'quote', 'paragraph', 'code-block', 'paragraph',
    ])
    expect(tree.slice(0, 3).map(node => node.type === 'heading' ? node.level : 0)).toEqual([1, 2, 3])
    expect(tree[6]).toMatchObject({
      type: 'paragraph',
      children: [
        { type: 'strong', children: [{ type: 'text', value: '太字' }] },
        { type: 'text', value: 'と' },
        { type: 'emphasis', children: [{ type: 'text', value: '斜体' }] },
        { type: 'text', value: 'と' },
        { type: 'code', value: 'code' },
      ],
    })
    expect(tree[7]).toEqual({ type: 'code-block', value: 'const answer = true' })
    expect(tree[8]).toMatchObject({
      type: 'paragraph',
      children: [
        { type: 'link', href: 'https://docs.example.test/guide', children: [{ type: 'text', value: '資料' }] },
        { type: 'text', value: ' と ' },
        { type: 'link', href: 'https://plain.example.test/path', children: [{ type: 'text', value: 'https://plain.example.test/path' }] },
      ],
    })
  })

  it('keeps HTML and links with unsafe schemes as text', () => {
    const tree = parseMarkdown('<script>危険</script> [実行](javascript:alert(1)) [文書](file:///vault)')

    expect(tree).toEqual([{
      type: 'paragraph',
      children: [{ type: 'text', value: '<script>危険</script> [実行](javascript:alert(1)) [文書](file:///vault)' }],
    }])
  })

  it('keeps nested lists and unfinished marks readable', () => {
    const tree = parseMarkdown(`- 親
  1. 子
     - 孫

**閉じていない
[行き先](https://docs.example.test`)

    expect(tree[0]).toMatchObject({
      type: 'list', ordered: false, items: [{ children: [{ type: 'text', value: '親' }], nested: [{
        type: 'list', ordered: true, items: [{ children: [{ type: 'text', value: '子' }], nested: [{
          type: 'list', ordered: false, items: [{ children: [{ type: 'text', value: '孫' }], nested: [] }],
        }] }],
      }] }],
    })
    expect(tree[1]).toEqual({
      type: 'paragraph',
      children: [{ type: 'text', value: '**閉じていない\n[行き先](https://docs.example.test' }],
    })
  })

  it('keeps unsupported image syntax as text', () => {
    expect(parseMarkdown('![絵](https://images.example.test/picture.png)')).toEqual([{
      type: 'paragraph',
      children: [{ type: 'text', value: '![絵](https://images.example.test/picture.png)' }],
    }])
  })

  it('does not let an unmatched bracket consume a later valid link', () => {
    expect(parseMarkdown('[ は文字 [資料](https://docs.example.test/guide)')).toEqual([{
      type: 'paragraph',
      children: [
        { type: 'text', value: '[ は文字 ' },
        { type: 'link', href: 'https://docs.example.test/guide', children: [{ type: 'text', value: '資料' }] },
      ],
    }])
  })

  it('keeps inline formatting when a list item continues on the next line', () => {
    expect(parseMarkdown('- **親**\n  続き')).toEqual([{
      type: 'list', ordered: false, items: [{
        children: [
          { type: 'strong', children: [{ type: 'text', value: '親' }] },
          { type: 'text', value: '\n続き' },
        ],
        nested: [],
      }],
    }])
  })

  it('reads task list marks as checked or unchecked items without the bracket text', () => {
    const tree = parseMarkdown('- [ ] 未着手\n- [x] 済み\n  - [X] 子の済み\n\n1. [ ] 番号の未着手')

    expect(tree[0]).toEqual({
      type: 'list', ordered: false, items: [
        { checked: false, children: [{ type: 'text', value: '未着手' }], nested: [] },
        { checked: true, children: [{ type: 'text', value: '済み' }], nested: [{
          type: 'list', ordered: false, items: [{ checked: true, children: [{ type: 'text', value: '子の済み' }], nested: [] }],
        }] },
      ],
    })
    expect(tree[1]).toEqual({
      type: 'list', ordered: true, items: [{ checked: false, children: [{ type: 'text', value: '番号の未着手' }], nested: [] }],
    })
  })

  it('keeps bracket text that is not a task mark as an ordinary item', () => {
    const tree = parseMarkdown('- [ ]\n- [x]詰めて\n- [資料](https://docs.example.test/guide)\n- [y] 違う印')
    const items = tree[0]!.type === 'list' ? tree[0]!.items : []

    expect(items).toHaveLength(4)
    expect(items.map(item => 'checked' in item)).toEqual([false, false, false, false])
    expect(items[0]!.children).toEqual([{ type: 'text', value: '[ ]' }])
    expect(items[1]!.children).toEqual([{ type: 'text', value: '[x]詰めて' }])
    expect(items[2]!.children[0]).toMatchObject({ type: 'link', href: 'https://docs.example.test/guide' })
    expect(items[3]!.children).toEqual([{ type: 'text', value: '[y] 違う印' }])
  })

  it('links mailto only for one well-formed address', () => {
    expect(parseMarkdown('[窓口](mailto:support.desk+kv@mail.example.test)')).toEqual([{
      type: 'paragraph',
      children: [{ type: 'link', href: 'mailto:support.desk+kv@mail.example.test', children: [{ type: 'text', value: '窓口' }] }],
    }])
    for (const target of [
      'mailto:a@example.test,b@example.test',
      'mailto:a@example.test?cc=b@example.test',
      'mailto:a@example.test?subject=hi',
      'mailto:',
      'mailto:no-at-sign',
      'mailto:a%0A@example.test',
      'mailto:a@localhost',
      'mailto:a..b@example.test',
      'mailto:a@-bad.example.test',
      `mailto:${'a'.repeat(250)}@example.test`,
    ]) {
      const source = `[宛先](${target})`
      expect(parseMarkdown(source), target).toEqual([{ type: 'paragraph', children: [{ type: 'text', value: source }] }])
    }
  })
})
