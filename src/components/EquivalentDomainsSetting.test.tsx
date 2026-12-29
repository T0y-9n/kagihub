import { readFileSync } from 'node:fs'
import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, describe, expect, it } from 'vitest'
import { DEFAULT_EQUIVALENT_DOMAIN_GROUPS, EMPTY_EQUIVALENT_DOMAIN_SETTINGS } from '../core/equivalentDomains'
import { setLocale } from '../i18n'
import { EquivalentDomainsSetting } from './EquivalentDomainsSetting'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

afterEach(() => { setLocale('ja') })

const noop = async () => true

describe('the equivalent domains section', () => {
  it('lists every bundled group with a box that is ticked while the group is used', () => {
    const html = renderToStaticMarkup(<EquivalentDomainsSetting value={{ custom: [], excludedDefaults: ['apple'] }} onSave={noop} />)
    expect(html).toContain('同じサイトとして扱うドメイン')
    const boxes = html.match(/<input type="checkbox"[^>]*>/gu) ?? []
    expect(boxes.length).toBe(DEFAULT_EQUIVALENT_DOMAIN_GROUPS.length)
    expect(boxes.filter(box => box.includes('checked')).length).toBe(DEFAULT_EQUIVALENT_DOMAIN_GROUPS.length - 1)
    const appleBox = boxes.find(box => box.includes('apple.com'))
    expect(appleBox).toBeDefined()
    expect(appleBox).not.toContain('checked')
    expect(html).toContain('icloud.com')
  })

  it('shows the person\'s own groups with a remove button, and the box to add one', () => {
    const html = renderToStaticMarkup(<EquivalentDomainsSetting value={{ custom: [['a.example.test', 'b.example.test']], excludedDefaults: [] }} onSave={noop} />)
    expect(html).toContain('a.example.test, b.example.test')
    expect(html).toMatch(/<button[^>]*aria-label="a\.example\.test, b\.example\.test の組を外す"/u)
    expect(html).toMatch(/<input[^>]*aria-label="同じサイトとして扱うドメインの組"/u)
    expect(html).toContain('組を足す</button>')
    expect(html).toContain('完全一致')
  })

  it('reads in English once the language is English', () => {
    setLocale('en')
    const html = renderToStaticMarkup(<EquivalentDomainsSetting value={EMPTY_EQUIVALENT_DOMAIN_SETTINGS} onSave={noop} />)
    expect(html).toContain('Equivalent domains')
    expect(html).toContain('Add group</button>')
    expect(html).not.toMatch(/[぀-ヿ一-鿿]/u)
  })

  it('sits inside the security settings window when the caller passes it', () => {
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={noop} onOpenEntry={noop} onClose={noop}
      equivalentDomainsSetting={<EquivalentDomainsSetting value={EMPTY_EQUIVALENT_DOMAIN_SETTINGS} onSave={noop} />} />)
    expect(html).toContain('同じサイトとして扱うドメイン')
    const app = readFileSync(new URL('../App.tsx', import.meta.url), 'utf8')
    expect(app).toContain('equivalentDomainsSetting={<EquivalentDomainsSetting')
  })
})
