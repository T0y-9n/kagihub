import { mkdtemp, open, rmdir, unlink } from 'node:fs/promises'
import { openAsBlob } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { importExportFile } from './importFile'

/** A file picked on disk whose bytes are gone by the time it is read, so any attempt to read it fails differently. */
async function vanishedFile(name: string, size: number): Promise<File> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-import-size-'))
  const path = join(directory, name)
  const handle = await open(path, 'w')
  await handle.truncate(size)
  await handle.close()
  const file = new File([await openAsBlob(path)], name)
  await unlink(path)
  await rmdir(directory)
  return file
}

describe('import file size', () => {
  it('refuses a file that is too large before reading it', async () => {
    const size = 20 * 1024 * 1024 + 1
    for (const name of ['large.csv', 'large.json', 'large.cxf']) {
      const file = await vanishedFile(name, size)
      expect(file.size).toBe(size)
      await expect(importExportFile(file, [])).rejects.toThrow('ファイルは20MB以下にしてください。')
    }
  })
})
