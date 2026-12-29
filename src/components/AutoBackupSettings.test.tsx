import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { DEFAULT_AUTO_BACKUP } from '../features/backup/autoBackup'
import { AutoBackupSettings } from './AutoBackupSettings'

const noop = () => undefined
const restore = async () => undefined

it('shows the fixed retention policy, folder and restore control', () => {
  const html = renderToStaticMarkup(<AutoBackupSettings settings={{ ...DEFAULT_AUTO_BACKUP, enabled: true, folder: 'D:\\KV', interval: 'weekly', keep: 30, lastSuccessAt: '2026-12-02T06:30:05.042Z' }}
    onChange={noop} onPickFolder={noop} onRestore={restore} />)
  expect(html).toMatch(/<input[^>]*type="checkbox"[^>]*aria-label="自動バックアップを使う"[^>]*checked=""/u)
  expect(html).toContain('直近3版')
  expect(html).toContain('暗号化バックアップから復元')
  expect(html).toContain('D:\\KV')
  expect(html).toContain('フォルダーを選ぶ')
  expect(html).toMatch(/最後に成功: 2026/u)
})

it('shows the missing folder and the last failure', () => {
  const html = renderToStaticMarkup(<AutoBackupSettings settings={{ ...DEFAULT_AUTO_BACKUP, lastFailureAt: '2026-12-02T06:30:05.042Z', lastFailure: 'AUTO_BACKUP_FOLDER_INVALID' }}
    onChange={noop} onPickFolder={noop} onRestore={restore} />)
  expect(html).toContain('まだ選んでいません')
  expect(html).toContain('まだ成功していません')
  expect(html).toContain('置き場のフォルダーが見つかりません')
})
