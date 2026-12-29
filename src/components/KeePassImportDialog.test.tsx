import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { KeePassImportDialog } from './KeePassImportDialog'

describe('KeePassImportDialog', () => {
  it('renders the file picker with the on-device safety notice and KeePass export help', () => {
    const html = renderToStaticMarkup(<KeePassImportDialog existing={[]} canWriteShared={false} onImport={async () => true} onClose={() => {}} />)
    expect(html).toContain('KeePass から取り込む')
    expect(html).toContain('サーバーへ送信しません')
    expect(html).toContain('暗号化されたKDBX')
    expect(html).toContain('accept=".kdbx,.xml,.csv,application/octet-stream,text/xml,application/xml,text/csv"')
  })
})
