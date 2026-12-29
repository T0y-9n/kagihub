import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { TagManagerDialog } from './TagManagerDialog'

async function refuseUnexpectedChange(): Promise<void> {
  throw new Error('描画中にタグを変更してはいけません。')
}

function refuseUnexpectedClose(): void {
  throw new Error('描画中に窓を閉じてはいけません。')
}

describe('tag manager dialog', () => {
  it('shows counts and rename/remove actions inside the small tag window', () => {
    const html = renderToStaticMarkup(<TagManagerDialog tags={[{ label: '仕事', count: 3 }, { label: '重要', count: 1 }]}
      canEdit onRename={refuseUnexpectedChange} onRemove={refuseUnexpectedChange} onClose={refuseUnexpectedClose} />)

    expect(html).toContain('タグの整理')
    expect(html).toContain('仕事')
    expect(html).toContain('3件')
    expect(html).toContain('タグ「仕事」の名前を変える')
    expect(html).toContain('タグ「仕事」を外す')
  })

  it('keeps the list visible but disables changes for a shared-space member without write permission', () => {
    const html = renderToStaticMarkup(<TagManagerDialog tags={[{ label: '共有', count: 2 }]}
      canEdit={false} onRename={refuseUnexpectedChange} onRemove={refuseUnexpectedChange} onClose={refuseUnexpectedClose} />)

    expect(html).toContain('共有のタグを変える権限がありません')
    expect(html).toContain('aria-label="タグ「共有」の名前を変える" disabled=""')
    expect(html).toContain('aria-label="タグ「共有」を外す" disabled=""')
  })
})
