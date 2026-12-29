import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import {
  decryptVaultEnvelope, deriveUserKek, encryptVaultDocument, generateSpaceDek, randomBytes, wrapSpaceKey,
  type VaultDocument,
} from '../../core'
import type { StoredCipherEnvelope, StoredVaultMetadata } from '../../storage/encryptedVaultStore'
import { buildEncryptedVaultBackup, validateEncryptedVaultBackup } from '../../storage/vaultBackup'
import {
  DEFAULT_AUTO_BACKUP, applyAutoBackupResult, autoBackupDue, autoBackupFailureText, autoBackupFileName, isAutoBackupFileName, parseAutoBackupSettings,
  runAutoBackup, savedBackupFileName, serializeAutoBackup, updateAutoBackupFolder,
  type AutoBackupSettings, type AutoBackupWrite,
} from './autoBackup'

const folders: string[] = []
afterEach(async () => { await Promise.all(folders.splice(0).map(folder => rm(folder, { recursive: true, force: true }))) })

const on = (patch: Partial<AutoBackupSettings> = {}): AutoBackupSettings => ({ ...DEFAULT_AUTO_BACKUP, enabled: true, folder: 'C:\\Backups', ...patch })

it('names saved versions by vault, local save day and stable backup ID', () => {
  expect(savedBackupFileName('a'.repeat(64), {
    sequence: 42, day: '20261202', createdAt: '2026-12-01T16:00:00.123Z',
    id: '11111111-2222-4333-8444-555555555555',
  })).toBe(`key-vault-save-${'a'.repeat(64)}-20261201-160000-123Z-0000000000000042-20261202-11111111222243338444555555555555.kvault`)
})

describe('auto backup schedule', () => {
  it('names files with the UTC date and time and recognises only that shape', () => {
    const name = autoBackupFileName(new Date('2026-12-02T06:30:05.042Z'))
    expect(name).toBe('key-vault-auto-20261202-063005-042Z.kvault')
    expect(isAutoBackupFileName(name)).toBe(true)
    expect(isAutoBackupFileName('key-vault-2026-12-02.kvault')).toBe(false)
    expect(isAutoBackupFileName('key-vault-auto-20261202-063005-042Z.kvault.txt')).toBe(false)
    expect(isAutoBackupFileName('..\\key-vault-auto-20261202-063005-042Z.kvault')).toBe(false)
  })

  it('never runs while off or without a folder', () => {
    const now = new Date('2026-12-02T00:00:00.000Z')
    expect(autoBackupDue({ ...DEFAULT_AUTO_BACKUP, folder: 'C:\\Backups' }, now, 'save')).toBe(false)
    expect(autoBackupDue(on({ folder: '' }), now, 'save')).toBe(false)
  })

  it('runs on every save only for the on-save interval', () => {
    const now = new Date('2026-12-02T00:00:00.000Z')
    const justNow = now.toISOString()
    expect(autoBackupDue(on({ interval: 'save', lastSuccessAt: justNow }), now, 'save')).toBe(true)
    expect(autoBackupDue(on({ interval: 'save', lastSuccessAt: justNow }), now, 'tick')).toBe(false)
  })

  it('waits a day or a week after the last success', () => {
    const last = '2026-12-01T00:00:00.000Z'
    expect(autoBackupDue(on({ interval: 'daily', lastSuccessAt: last }), new Date('2026-12-01T23:59:00.000Z'), 'tick')).toBe(false)
    expect(autoBackupDue(on({ interval: 'daily', lastSuccessAt: last }), new Date('2026-12-02T00:00:00.000Z'), 'tick')).toBe(true)
    expect(autoBackupDue(on({ interval: 'weekly', lastSuccessAt: last }), new Date('2026-12-07T00:00:00.000Z'), 'save')).toBe(false)
    expect(autoBackupDue(on({ interval: 'weekly', lastSuccessAt: last }), new Date('2026-12-08T00:00:00.000Z'), 'save')).toBe(true)
    expect(autoBackupDue(on({ interval: 'weekly' }), new Date('2026-12-08T00:00:00.000Z'), 'tick')).toBe(true)
  })

  it('waits an hour after a failure before the timer tries again', () => {
    const settings = on({ interval: 'daily', lastFailureAt: '2026-12-02T00:00:00.000Z' })
    expect(autoBackupDue(settings, new Date('2026-12-02T00:30:00.000Z'), 'tick')).toBe(false)
    expect(autoBackupDue(settings, new Date('2026-12-02T01:00:00.000Z'), 'tick')).toBe(true)
  })

  it('clears the old folder outcome only when the selected folder changes', () => {
    const settings = on({ interval: 'weekly', lastSuccessAt: '2026-12-01T23:40:00.000Z',
      lastFailureAt: '2026-12-01T23:50:00.000Z', lastFailure: 'AUTO_BACKUP_WRITE_FAILED' })
    expect(updateAutoBackupFolder(settings, settings.folder)).toEqual(settings)
    const next = updateAutoBackupFolder(settings, 'C:/OtherBackups')
    expect(next).toEqual(on({ folder: 'C:/OtherBackups', interval: 'weekly' }))
    expect(autoBackupDue(next, new Date('2026-12-02T00:00:00.000Z'), 'tick')).toBe(true)
  })

  it('falls back to the default for broken stored settings and keeps valid ones', () => {
    expect(parseAutoBackupSettings(null)).toEqual(DEFAULT_AUTO_BACKUP)
    expect(parseAutoBackupSettings('{')).toEqual(DEFAULT_AUTO_BACKUP)
    expect(parseAutoBackupSettings(JSON.stringify({ ...on(), keep: 7 }))).toEqual(DEFAULT_AUTO_BACKUP)
    expect(parseAutoBackupSettings(JSON.stringify({ ...on(), interval: 'hourly' }))).toEqual(DEFAULT_AUTO_BACKUP)
    const stored = on({ interval: 'weekly', keep: 30, lastSuccessAt: '2026-12-01T00:00:00.000Z' })
    expect(parseAutoBackupSettings(JSON.stringify(stored))).toEqual(stored)
    expect(DEFAULT_AUTO_BACKUP.keep).toBe(10)
    expect(DEFAULT_AUTO_BACKUP.enabled).toBe(false)
  })
})

async function realSpace(spaceId: string, kdf: Awaited<ReturnType<typeof deriveUserKek>>, secret: string) {
  const document: VaultDocument = {
    schemaVersion: 1, vaultId: `vault-${spaceId}`, spaceId, name: spaceId,
    createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z',
    entries: [{ id: `entry-${spaceId}`, parentId: null, kind: 'login', title: 'Portal', urls: [],
      fields: [{ id: 'field-a', label: 'Value', value: secret, purpose: 'password', sensitive: true, autofill: true }],
      tags: [], favorite: false, createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z',
      updatedByDeviceId: 'device-a', revision: 1 }],
    tombstones: [], changes: [], settings: {},
  }
  const dek = generateSpaceDek()
  const wrapped = [
    await wrapSpaceKey(dek, kdf.key, 'user', 'member-a', document.vaultId),
    await wrapSpaceKey(dek, randomBytes(32), 'organization-management', 'org-a', document.vaultId),
  ]
  const record: StoredCipherEnvelope = { spaceId, revision: 3, savedAt: '2026-12-01T00:00:00.000Z', envelope: await encryptVaultDocument(document, dek, wrapped, kdf.kdf) }
  return { record, dek, document }
}

describe('auto backup run', () => {
  it.each(['success', 'failure'] as const)('lets the new folder back up after the old write reports %s', async (outcome) => {
    const oldFolder = await mkdtemp(join(tmpdir(), 'kv-auto-backup-old-'))
    const newFolder = await mkdtemp(join(tmpdir(), 'kv-auto-backup-new-'))
    folders.push(oldFolder, newFolder)
    const secret = crypto.randomUUID()
    const kdf = await deriveUserKek(crypto.randomUUID(), randomBytes(32), { memoryKiB: 19 * 1024, iterations: 2 })
    const shared = await realSpace(crypto.randomUUID(), kdf, secret)
    const personal = await realSpace(crypto.randomUUID(), kdf, secret)
    const metadata: StoredVaultMetadata = {
      id: 'organization', organizationId: 'org-a', userId: 'member-a', ownerUserId: 'owner-a', role: 'member',
      spaceIds: { shared: shared.record.spaceId, personal: personal.record.spaceId }, savedAt: '2026-12-01T00:00:00.000Z',
    }
    const now = new Date('2026-12-02T06:30:05.042Z')
    const later = new Date(now.getTime() + 1000)
    const create = () => buildEncryptedVaultBackup(metadata, shared.record, personal.record, now)
    let settings = on({ folder: oldFolder, interval: 'daily' })
    const writeBackup = async (request: AutoBackupWrite, target = request.folder) => {
      const savedPath = join(target, request.fileName)
      await writeFile(savedPath, request.contents)
      return { savedPath, cleanupFailures: 0, cleanupScanFailed: false }
    }
    const oldResult = await runAutoBackup({
      settings, now, trigger: 'tick', create,
      write: async (request) => {
        settings = updateAutoBackupFolder(settings, newFolder)
        const target = outcome === 'success' ? request.folder : join(request.folder, 'missing')
        return writeBackup(request, target)
      },
    })
    expect(oldResult?.folder).toBe(oldFolder)
    expect(Boolean(oldResult?.lastFailure)).toBe(outcome === 'failure')
    settings = applyAutoBackupResult(settings, oldResult!) ?? settings
    expect(settings.folder).toBe(newFolder)
    const newResult = await runAutoBackup({
      settings, now: later, trigger: 'tick', create,
      write: (request) => writeBackup(request),
    })
    expect(newResult?.lastSuccessAt).toBe(later.toISOString())
    expect(await readdir(oldFolder)).toEqual(outcome === 'success' ? [autoBackupFileName(now)] : [])
    const text = await readFile(join(newFolder, autoBackupFileName(later)), 'utf8')
    const restored = await validateEncryptedVaultBackup(JSON.parse(text))
    const opened = await decryptVaultEnvelope(restored.spaces[1]!.envelope, personal.dek)
    expect(opened.entries[0]!.fields[0]!.value).toBe(secret)
  }, 60_000)

  it('backs up the latest saved contents after an overlapping write finishes', async () => {
    const folder = await mkdtemp(join(tmpdir(), 'kv-auto-backup-overlap-'))
    folders.push(folder)
    const kdf = await deriveUserKek(crypto.randomUUID(), randomBytes(32), { memoryKiB: 19 * 1024, iterations: 2 })
    const shared = await realSpace(crypto.randomUUID(), kdf, crypto.randomUUID())
    const original = await realSpace(crypto.randomUUID(), kdf, crypto.randomUUID())
    const latestSecret = crypto.randomUUID()
    const latest = await realSpace(original.record.spaceId, kdf, latestSecret)
    const metadata: StoredVaultMetadata = {
      id: 'organization', organizationId: 'org-a', userId: 'member-a', ownerUserId: 'owner-a', role: 'member',
      spaceIds: { shared: shared.record.spaceId, personal: original.record.spaceId }, savedAt: '2026-12-01T00:00:00.000Z',
    }
    let signalFirstWrite!: () => void
    const firstWrite = new Promise<void>(resolve => { signalFirstWrite = resolve })
    let releaseFirstWrite!: () => void
    const releaseWrite = new Promise<void>(resolve => { releaseFirstWrite = resolve })
    const base = Date.parse('2026-12-02T06:30:05.000Z')
    let generation = 0
    let personal = original.record
    const schedule = serializeAutoBackup(async (trigger) => {
      const now = new Date(base + generation++)
      await runAutoBackup({
        settings: on({ folder, interval: 'save' }), now, trigger,
        create: () => buildEncryptedVaultBackup(metadata, shared.record, personal, now),
        write: async (request) => {
          if (now.getTime() === base) {
            signalFirstWrite()
            await releaseWrite
          }
          const savedPath = join(request.folder, request.fileName)
          await writeFile(savedPath, request.contents)
          return { savedPath, cleanupFailures: 0, cleanupScanFailed: false }
        },
      })
    })
    const first = schedule('save')
    await firstWrite
    personal = latest.record
    const second = schedule('save')
    releaseFirstWrite()
    await Promise.all([first, second])

    const files = (await readdir(folder)).sort()
    expect(files).toHaveLength(2)
    const restored = await validateEncryptedVaultBackup(JSON.parse(await readFile(join(folder, files[1]!), 'utf8')))
    const opened = await decryptVaultEnvelope(restored.spaces[1]!.envelope, latest.dek)
    expect(opened.entries[0]!.fields[0]!.value).toBe(latestSecret)
  }, 60_000)

  it('writes the encrypted backup to a real folder and the written file opens again', async () => {
    const folder = await mkdtemp(join(tmpdir(), 'kv-auto-backup-'))
    folders.push(folder)
    const secret = crypto.randomUUID()
    const kdf = await deriveUserKek(crypto.randomUUID(), randomBytes(32), { memoryKiB: 19 * 1024, iterations: 2 })
    const shared = await realSpace(crypto.randomUUID(), kdf, secret)
    const personal = await realSpace(crypto.randomUUID(), kdf, secret)
    const metadata: StoredVaultMetadata = {
      id: 'organization', organizationId: 'org-a', userId: 'member-a', ownerUserId: 'owner-a', role: 'member',
      spaceIds: { shared: shared.record.spaceId, personal: personal.record.spaceId }, savedAt: '2026-12-01T00:00:00.000Z',
    }
    const now = new Date('2026-12-02T06:30:05.042Z')
    const requests: AutoBackupWrite[] = []
    const next = await runAutoBackup({
      settings: on({ folder, interval: 'daily', keep: 5 }), now, trigger: 'tick',
      create: async () => buildEncryptedVaultBackup(metadata, shared.record, personal.record, now),
      write: async (request) => {
        requests.push(request)
        const savedPath = join(request.folder, request.fileName)
        await writeFile(savedPath, request.contents)
        return { savedPath, cleanupFailures: 0, cleanupScanFailed: false }
      },
    })
    expect(next).toMatchObject({ lastSuccessAt: now.toISOString(), lastFailure: undefined })
    expect(requests).toHaveLength(1)
    expect(requests[0]!.keep).toBe(5)
    expect(await readdir(folder)).toEqual(['key-vault-auto-20261202-063005-042Z.kvault'])
    const text = await readFile(join(folder, requests[0]!.fileName), 'utf8')
    expect(text).not.toContain(secret)
    const restored = await validateEncryptedVaultBackup(JSON.parse(text))
    const opened = await decryptVaultEnvelope(restored.spaces[1]!.envelope, personal.dek)
    expect(opened.entries[0]!.fields[0]!.value).toBe(secret)
  }, 60_000)

  it('records a saved backup with a separate count of old files that could not be removed', async () => {
    const now = new Date('2026-12-02T06:30:05.042Z')
    const kdf = await deriveUserKek(crypto.randomUUID(), randomBytes(32), { memoryKiB: 19 * 1024, iterations: 2 })
    const shared = await realSpace(crypto.randomUUID(), kdf, crypto.randomUUID())
    const personal = await realSpace(crypto.randomUUID(), kdf, crypto.randomUUID())
    const metadata: StoredVaultMetadata = {
      id: 'organization', organizationId: 'org-a', userId: 'member-a', ownerUserId: 'owner-a', role: 'member',
      spaceIds: { shared: shared.record.spaceId, personal: personal.record.spaceId }, savedAt: now.toISOString(),
    }
    const result = await runAutoBackup({
      settings: on(), now, trigger: 'tick',
      create: () => buildEncryptedVaultBackup(metadata, shared.record, personal.record, now),
      write: async ({ folder, fileName }) => ({ savedPath: join(folder, fileName), cleanupFailures: 2, cleanupScanFailed: false }),
    })
    expect(result?.lastSuccessAt).toBe(now.toISOString())
    expect(result?.lastFailureAt).toBe(now.toISOString())
    const settings = parseAutoBackupSettings(JSON.stringify(result))
    expect(settings.lastFailure).toBe('AUTO_BACKUP_PRUNE_FAILED')
    expect(settings.lastCleanupFailures).toBe(2)
    expect(autoBackupFailureText(settings.lastFailure!, settings.lastCleanupFailures)).toContain('2')
  }, 60_000)

  it('records the failure and keeps the last success when writing fails', async () => {
    const now = new Date('2026-12-02T06:30:05.042Z')
    const settings = on({ lastSuccessAt: '2026-11-30T00:00:00.000Z' })
    const next = await runAutoBackup({
      settings, now, trigger: 'tick',
      create: async () => { throw new Error('暗号化金庫の利用者情報が見つかりません。') },
      write: async () => { throw new Error('unexpected backup write') },
    })
    expect(next).toMatchObject({ lastSuccessAt: '2026-11-30T00:00:00.000Z', lastFailureAt: now.toISOString(), lastFailure: '暗号化金庫の利用者情報が見つかりません。' })
  })

  it('still runs the save that waited when the run before it failed', async () => {
    const ran: string[] = []
    let fail!: () => void
    const blocked = new Promise<void>((_, reject) => { fail = () => reject(new Error('first run failed')) })
    const schedule = serializeAutoBackup(async (trigger) => {
      ran.push(trigger)
      if (ran.length === 1) await blocked
    })
    const first = schedule('tick')
    await schedule('save')
    fail()
    await expect(first).rejects.toThrow('first run failed')
    expect(ran).toEqual(['tick', 'save'])
  })

  it('never shows a failure it has no sentence for', () => {
    expect(autoBackupFailureText('os error 5: C:/Users/someone')).toBe(autoBackupFailureText('AUTO_BACKUP_WRITE_FAILED'))
  })

  it('does nothing when the interval has not come', async () => {
    const now = new Date('2026-12-02T06:30:05.042Z')
    let created = 0
    const next = await runAutoBackup({
      settings: on({ lastSuccessAt: '2026-12-02T06:00:00.000Z' }), now, trigger: 'tick',
      create: async () => { created += 1; throw new Error('not expected') }, write: async () => { throw new Error('unexpected backup write') },
    })
    expect(next).toBeNull()
    expect(created).toBe(0)
  })
})
