import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { DesktopSecuritySettings } from './DesktopSecuritySettings'

function getByRole(markup: string, role: string, name: string): string {
  const found = (markup.match(/<[^>]+>/gu) ?? []).find(tag => tag.includes(`role="${role}"`) && tag.includes(`aria-label="${name}"`))
  if (!found) throw new Error(`role=${role} name=${name} がありません`)
  return found
}

it('names every desktop security control and the registration status', () => {
  const html = renderToStaticMarkup(<DesktopSecuritySettings />)
  expect(getByRole(html, 'checkbox', '全体の近道キーを使う')).toBeTruthy()
  expect(getByRole(html, 'status', '全体の近道キーの状態')).toBeTruthy()
  expect(getByRole(html, 'checkbox', 'Auto-Typeの全体の近道キーを使う')).toBeTruthy()
  expect(getByRole(html, 'status', 'Auto-Typeの全体の近道キーの状態')).toBeTruthy()
  expect(getByRole(html, 'checkbox', '最小化したら金庫をロックする')).toBeTruthy()
  expect(getByRole(html, 'checkbox', 'トレイにしまったら金庫をロックする')).toBeTruthy()
  expect(html).toContain('aria-label="すぐ呼べる検索の近道キー"')
  expect(html).toContain('aria-label="Auto-Typeの近道キー"')
})

it('disables Windows Hello enrollment and explains why the provider is unavailable', () => {
  const html = renderToStaticMarkup(<DesktopSecuritySettings windowsHello={{
    enabled: false,
    availability: 'unavailable',
    unavailableReason: 'Windows Hello の鍵の置き場を開けません。',
  }} />)
  const control = getByRole(html, 'checkbox', 'Windows Hello で開く')
  expect(control).toContain('disabled=""')
  expect(html).toContain('Windows Hello の鍵の置き場を開けません。')
})

it('shows the unexpected-prompt warning while Windows Hello unlock is enabled', () => {
  const html = renderToStaticMarkup(<DesktopSecuritySettings windowsHello={{
    enabled: true,
    availability: 'available',
  }} />)
  expect(html).toContain('不意に出た確認を通すと、金庫を開かれるおそれがあります。')
  expect(html).toContain('この設定では、同じ PC の悪意あるプログラムが Windows Hello の確認を出すことを防げません。')
  expect(html).toContain('金庫を開こうとしていないときに出た Windows Hello の確認は、取り消してください。')
})
