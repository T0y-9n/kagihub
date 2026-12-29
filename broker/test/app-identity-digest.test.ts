import { createHash } from 'node:crypto'
import { mkdtemp, rmdir, stat, unlink, utimes, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { fileDigest } from '../src/app-identity.js'

it('hashes the current file even when its size and modification time are unchanged', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'kv-app-digest-'))
  const path = join(directory, 'sample.dat')
  const modified = new Date('2026-01-01T00:00:00.000Z')
  const digest = (contents: string) => createHash('sha256').update(contents).digest('hex')
  try {
    await writeFile(path, 'before')
    await utimes(path, modified, modified)
    const before = await stat(path)
    expect(await fileDigest(path)).toBe(digest('before'))

    await writeFile(path, 'second')
    await utimes(path, modified, modified)
    const after = await stat(path)
    expect(after.size).toBe(before.size)
    expect(after.mtimeMs).toBe(before.mtimeMs)
    expect(await fileDigest(path)).toBe(digest('second'))
  } finally {
    await unlink(path)
    await rmdir(directory)
  }
})
