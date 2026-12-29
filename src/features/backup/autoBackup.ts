// Automatic encrypted backup (KeePass triggers / Enpass auto backup).
// The settings are per device (localStorage). The backup itself is the same ciphertext
// `.kvault` the manual backup makes; the desktop shell only writes those bytes into the
// folder the user chose and prunes older files of its own name shape (auto_backup.rs).
import { t, tKey } from '../../i18n/translate'
import { sha256, utf8 } from '../../core'
import { acknowledgeSavedVaultBackup, readNextSavedVaultBackup, type SavedVaultBackup } from '../../storage/encryptedVaultStore'
import { buildEncryptedVaultBackup, serializeEncryptedVaultBackup, type EncryptedVaultBackupV1 } from '../../storage/vaultBackup'

export type AutoBackupInterval = 'save' | 'daily' | 'weekly'
export const AUTO_BACKUP_INTERVALS: readonly AutoBackupInterval[] = ['save', 'daily', 'weekly']
export const AUTO_BACKUP_KEEP_CHOICES = [5, 10, 30] as const
export type AutoBackupKeep = typeof AUTO_BACKUP_KEEP_CHOICES[number]

export interface AutoBackupSettings {
  enabled: boolean
  interval: AutoBackupInterval
  /** Absolute folder picked through the native dialog; empty until chosen. */
  folder: string
  keep: AutoBackupKeep
  lastSuccessAt?: string
  lastFailureAt?: string
  /** Error text or code of the last failed run; cleared by the next success. */
  lastFailure?: string
  lastCleanupFailures?: number
}

export const DEFAULT_AUTO_BACKUP: AutoBackupSettings = { enabled: false, interval: 'daily', folder: '', keep: 10 }

export const AUTO_BACKUP_STORAGE_NAME = 'key-vault:auto-backup'

const DAY_MS = 24 * 60 * 60 * 1000
const INTERVAL_MS: Record<Exclude<AutoBackupInterval, 'save'>, number> = { daily: DAY_MS, weekly: 7 * DAY_MS }
/** After a failure the timer waits this long, so a missing folder does not notify every tick. */
const RETRY_AFTER_FAILURE_MS = 60 * 60 * 1000

const NAME_PATTERN = /^key-vault-auto-\d{8}-\d{6}-\d{3}Z\.kvault$/u

/** What woke the scheduler: a saved change to the vault, or the periodic timer. */
export type AutoBackupTrigger = 'save' | 'tick'

export function serializeAutoBackup(run: (trigger: AutoBackupTrigger) => Promise<void>) {
  let running = false
  let pendingSave = false
  return async (trigger: AutoBackupTrigger): Promise<void> => {
    if (running) {
      if (trigger === 'save') pendingSave = true
      return
    }
    running = true
    try {
      let next: AutoBackupTrigger | null = trigger
      let failure: { reason: unknown } | null = null
      while (next) {
        // A failed run must not drop the save that arrived while it was running.
        try { await run(next) } catch (reason) { failure ??= { reason } }
        next = pendingSave ? 'save' : null
        pendingSave = false
      }
      if (failure) throw failure.reason
    } finally {
      running = false
    }
  }
}

export interface AutoBackupWriteResult {
  savedPath: string
  cleanupFailures: number
  cleanupScanFailed: boolean
}

function savedBackupOutcome(settings: AutoBackupSettings, at: string, result: AutoBackupWriteResult): AutoBackupSettings {
  const cleanupFailed = result.cleanupScanFailed || result.cleanupFailures > 0
  return {
    ...settings,
    lastSuccessAt: at,
    lastFailureAt: cleanupFailed ? at : undefined,
    lastFailure: cleanupFailed ? 'AUTO_BACKUP_PRUNE_FAILED' : undefined,
    lastCleanupFailures: result.cleanupFailures || undefined,
  }
}

export interface AutoBackupWrite {
  folder: string
  fileName: string
  contents: string
  keep: AutoBackupKeep
}

/** `key-vault-auto-YYYYMMDD-HHMMSS-mmmZ.kvault` in UTC, so names sort in time order. */
export function autoBackupFileName(date: Date): string {
  const iso = date.toISOString()
  return `key-vault-auto-${iso.slice(0, 10).replaceAll('-', '')}-${iso.slice(11, 19).replaceAll(':', '')}-${iso.slice(20, 23)}Z.kvault`
}

export function savedBackupFileName(vault: string, snapshot: Pick<SavedVaultBackup, 'sequence' | 'day' | 'createdAt' | 'id'>): string {
  const stamp = autoBackupFileName(new Date(snapshot.createdAt)).slice('key-vault-auto-'.length, -'.kvault'.length)
  const sequence = String(snapshot.sequence).padStart(16, '0')
  return `key-vault-save-${vault}-${stamp}-${sequence}-${snapshot.day}-${snapshot.id.replaceAll('-', '')}.kvault`
}

export async function flushSavedVaultBackups(
  getSettings: () => AutoBackupSettings,
  write: (request: Omit<AutoBackupWrite, 'keep'>) => Promise<AutoBackupWriteResult>,
  report: (settings: AutoBackupSettings) => void,
): Promise<void> {
  await navigator.locks.request('key-vault:saved-backup-writer', async () => {
    while (true) {
      const settings = getSettings()
      if (!settings.enabled || !settings.folder) return
      const snapshot = await readNextSavedVaultBackup()
      if (!snapshot) return
      const now = new Date().toISOString()
      try {
        const { metadata, shared, personal, createdAt } = snapshot
        const namespace = await sha256(utf8(JSON.stringify([metadata.organizationId, metadata.userId, metadata.spaceIds.shared, metadata.spaceIds.personal])))
        const vault = Array.from(namespace, byte => byte.toString(16).padStart(2, '0')).join('')
        const backup = await buildEncryptedVaultBackup(metadata, shared, personal, new Date(createdAt))
        const current = getSettings()
        if (!current.enabled || current.folder !== settings.folder) return
        const result = await write({ folder: settings.folder, fileName: savedBackupFileName(vault, snapshot), contents: serializeEncryptedVaultBackup(backup) })
        await acknowledgeSavedVaultBackup(snapshot.sequence)
        report(savedBackupOutcome(settings, now, result))
      } catch (error) {
        const message = typeof error === 'string' && Object.hasOwn(FAILURE_TEXT, error) ? error : 'AUTO_BACKUP_WRITE_FAILED'
        report({ ...settings, lastFailureAt: now, lastFailure: message, lastCleanupFailures: undefined })
        return
      }
    }
  })
}

export function isAutoBackupFileName(name: string): boolean {
  return NAME_PATTERN.test(name)
}

function isIsoDate(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value))
}

/** Reads stored settings; anything malformed falls back to the default (off). */
export function parseAutoBackupSettings(raw: string | null): AutoBackupSettings {
  if (!raw) return { ...DEFAULT_AUTO_BACKUP }
  let value: unknown
  try { value = JSON.parse(raw) } catch { return { ...DEFAULT_AUTO_BACKUP } }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return { ...DEFAULT_AUTO_BACKUP }
  const record = value as Record<string, unknown>
  if (typeof record.enabled !== 'boolean' || !AUTO_BACKUP_INTERVALS.includes(record.interval as AutoBackupInterval)
    || typeof record.folder !== 'string' || !AUTO_BACKUP_KEEP_CHOICES.includes(record.keep as AutoBackupKeep)
    || (record.lastSuccessAt !== undefined && !isIsoDate(record.lastSuccessAt))
    || (record.lastFailureAt !== undefined && !isIsoDate(record.lastFailureAt))
    || (record.lastFailure !== undefined && typeof record.lastFailure !== 'string')) return { ...DEFAULT_AUTO_BACKUP }
  const settings: AutoBackupSettings = { enabled: record.enabled, interval: record.interval as AutoBackupInterval, folder: record.folder, keep: record.keep as AutoBackupKeep }
  if (record.lastSuccessAt !== undefined) settings.lastSuccessAt = record.lastSuccessAt as string
  if (record.lastFailureAt !== undefined) settings.lastFailureAt = record.lastFailureAt as string
  if (record.lastFailure !== undefined) settings.lastFailure = record.lastFailure as string
  if (settings.lastFailure === 'AUTO_BACKUP_PRUNE_FAILED' && typeof record.lastCleanupFailures === 'number'
    && Number.isSafeInteger(record.lastCleanupFailures) && record.lastCleanupFailures > 0) {
    settings.lastCleanupFailures = record.lastCleanupFailures
  }
  return settings
}

export function readAutoBackupSettings(storage: Pick<Storage, 'getItem'> = localStorage): AutoBackupSettings {
  return parseAutoBackupSettings(storage.getItem(AUTO_BACKUP_STORAGE_NAME))
}

export function saveAutoBackupSettings(settings: AutoBackupSettings, storage: Pick<Storage, 'setItem'> = localStorage): void {
  storage.setItem(AUTO_BACKUP_STORAGE_NAME, JSON.stringify(settings))
}

export function updateAutoBackupFolder(settings: AutoBackupSettings, folder: string): AutoBackupSettings {
  if (folder === settings.folder) return settings
  return { ...settings, folder, lastSuccessAt: undefined, lastFailureAt: undefined, lastFailure: undefined, lastCleanupFailures: undefined }
}

export function applyAutoBackupResult(current: AutoBackupSettings, result: AutoBackupSettings): AutoBackupSettings | null {
  if (result.folder !== current.folder) return null
  return { ...current, lastSuccessAt: result.lastSuccessAt, lastFailureAt: result.lastFailureAt, lastFailure: result.lastFailure, lastCleanupFailures: result.lastCleanupFailures }
}

export function autoBackupDue(settings: AutoBackupSettings, now: Date, trigger: AutoBackupTrigger): boolean {
  if (!settings.enabled || !settings.folder) return false
  if (trigger === 'tick' && settings.lastFailureAt && now.getTime() - Date.parse(settings.lastFailureAt) < RETRY_AFTER_FAILURE_MS) return false
  if (settings.interval === 'save') return trigger === 'save'
  if (!settings.lastSuccessAt) return true
  return now.getTime() - Date.parse(settings.lastSuccessAt) >= INTERVAL_MS[settings.interval]
}

/**
 * Makes one backup when it is due. Returns the settings with the outcome recorded, or null
 * when nothing was due. Failures are recorded, never thrown, so the caller can notify.
 */
export async function runAutoBackup({ settings, now, trigger, create, write }: {
  settings: AutoBackupSettings
  now: Date
  trigger: AutoBackupTrigger
  create: () => Promise<EncryptedVaultBackupV1>
  write: (request: AutoBackupWrite) => Promise<AutoBackupWriteResult>
}): Promise<AutoBackupSettings | null> {
  if (!autoBackupDue(settings, now, trigger)) return null
  try {
    const backup = await create()
    const result = await write({ folder: settings.folder, fileName: autoBackupFileName(now), contents: serializeEncryptedVaultBackup(backup), keep: settings.keep })
    return savedBackupOutcome(settings, now.toISOString(), result)
  } catch (error) {
    const message = error instanceof Error ? error.message : typeof error === 'string' ? error : 'AUTO_BACKUP_FAILED'
    return { ...settings, lastFailureAt: now.toISOString(), lastFailure: message, lastCleanupFailures: undefined }
  }
}

const FAILURE_TEXT: Record<string, string> = {
  AUTO_BACKUP_FOLDER_INVALID: tKey('置き場のフォルダーが見つかりません。フォルダーを選び直してください。'),
  AUTO_BACKUP_NAME_INVALID: tKey('バックアップの名前が正しくありません。'),
  AUTO_BACKUP_CONTENTS_INVALID: tKey('バックアップの中身が正しくありません。'),
  AUTO_BACKUP_KEEP_INVALID: tKey('残す世代の数が正しくありません。'),
  AUTO_BACKUP_WRITE_FAILED: tKey('フォルダーへ書けませんでした。空き容量と書き込みの許可を確かめてください。'),
  AUTO_BACKUP_PRUNE_FAILED: tKey('控えは保存しました。古い控えの整理は次回にやり直します。'),
}

/** Turns the stored failure code into a sentence. Anything else (an older version stored raw messages) gets the general one. */
export function autoBackupFailureText(failure: string, cleanupFailures?: number): string {
  if (failure === 'AUTO_BACKUP_PRUNE_FAILED' && cleanupFailures) {
    return t('控えは保存しました。古い控えの整理に{count}件失敗しました。', { count: cleanupFailures })
  }
  return t(FAILURE_TEXT[Object.hasOwn(FAILURE_TEXT, failure) ? failure : 'AUTO_BACKUP_WRITE_FAILED'])
}
