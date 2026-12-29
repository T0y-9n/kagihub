import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { createReleaseWatch } from '../src/release-watch.js'

// Real files on disk only: the watch hashes the installed desktop executable and the
// atomic replace helper exactly as the daemon does after a Key-Vault update.
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex')

describe('installed release watch', () => {
  let release: string
  let desktop: string
  let helper: string

  beforeEach(async () => {
    release = join(tmpdir(), `kv-release-watch-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`)
    desktop = join(release, 'key-vault-desktop.exe')
    helper = join(release, 'key-vault-atomic-replace.exe')
    await mkdir(release, { recursive: true })
    await writeFile(desktop, 'desktop-0.1.54')
    await writeFile(helper, 'helper-0.1.54')
  })

  afterEach(async () => {
    await rm(release, { recursive: true, force: true })
  })

  const watchFor = () => createReleaseWatch({
    releasePath: release,
    atomicReplaceHelper: { path: helper, sha256: sha256('helper-0.1.54') },
  })

  it('stays quiet while the installed release is the one the broker was started with', () => {
    const watch = watchFor()
    expect(watch).toBeDefined()
    expect(watch!.check()).toBe('unchanged')
    expect(watch!.check()).toBe('unchanged')
  })

  it('reports a replaced release only after the new desktop and helper hold still for two checks', async () => {
    const watch = watchFor()!
    // An installer writes files one at a time: the desktop first, the helper later.
    await writeFile(desktop, 'desktop-0.1.55')
    expect(watch.check()).toBe('pending')
    await writeFile(helper, 'helper-0.1.55')
    expect(watch.check()).toBe('pending')
    expect(watch.check()).toBe('replaced')
  })

  it('treats a desktop that is missing mid-install as not settled yet', async () => {
    const watch = watchFor()!
    await rm(desktop)
    expect(watch.check()).toBe('pending')
    expect(watch.check()).toBe('pending')
    await writeFile(desktop, 'desktop-0.1.55')
    expect(watch.check()).toBe('pending')
    expect(watch.check()).toBe('replaced')
  })

  it('never calls a lone helper swap an update: the package is unchanged, so writes stay refused', async () => {
    const watch = watchFor()!
    await writeFile(helper, 'swapped-helper')
    expect(watch.check()).toBe('helper-changed-only')
    expect(watch.check()).toBe('helper-changed-only')
  })

  it('does not watch a broker started without the packaged helper or without a desktop beside it', async () => {
    expect(createReleaseWatch({ releasePath: release })).toBeUndefined()
    expect(createReleaseWatch({})).toBeUndefined()
    await rm(desktop)
    expect(watchFor()).toBeUndefined()
  })
  // The daemon checks every 10 s. Hashing the 7.3 MB desktop each time read ~8.5 MB per 10 s
  // (2026-12-13) although the files had not changed. The hashing below is the real SHA-256;
  // the wrapper only counts how many times a file had to be read.
  it('does not read an unchanged file again on every check', async () => {
    const reads: string[] = []
    const watch = createReleaseWatch({
      releasePath: release,
      atomicReplaceHelper: { path: helper, sha256: sha256('helper-0.1.54') },
    }, (path) => { reads.push(path); return sha256(readFileSync(path, 'utf8')) })!
    const atStart = reads.length
    expect(atStart).toBeGreaterThan(0)
    expect(watch.check()).toBe('unchanged')
    expect(watch.check()).toBe('unchanged')
    expect(reads.length - atStart).toBeLessThanOrEqual(1)
    await writeFile(desktop, 'desktop-0.1.55-longer')
    await writeFile(helper, 'helper-0.1.55-longer')
    expect(watch.check()).toBe('pending')
    expect(watch.check()).toBe('replaced')
  })
})
