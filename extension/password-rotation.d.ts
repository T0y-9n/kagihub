// Types for the plain-JS module the extension service worker loads directly (it cannot load TypeScript).
// The PWA imports the same file so the password generation algorithm exists exactly once in this repo.

export type RandomByteSource = (length: number) => Uint8Array

export interface MailboxPasswordPolicy {
  readonly length: number
  readonly minLength: number
  readonly maxLength: number
  readonly classes: readonly string[]
}

export interface StagedRotationRecord {
  handoffId: string
  credentialId: string
  credentialPath: string
  newPassword: string | null
  stagedAt: number
  outcome: 'promote' | 'rollback' | null
}

export interface BrokerRotation {
  handoffId: string
  appId: string
  displayName: string
  state: 'ROTATION_PENDING' | 'ROTATION_PROMOTED' | 'ROTATION_ROLLED_BACK' | 'ROTATION_UNRESOLVED'
  deliveredAt: number
  resolvedAt: number | null
  verified: boolean | null
}

export const MAILBOX_PASSWORD_POLICY: MailboxPasswordPolicy
export const ROTATION_PURPOSE: 'mail_password_rotation'
export const ROTATION_STAGED_KEY: string
export const ROTATION_OUTCOMES_KEY: string
export const ROTATION_REPORT_WINDOW_MS: number
export const MAX_ROTATION_RECORDS: number

export function generateFromClasses(classes: readonly string[], length: number, random?: RandomByteSource): string
export function generateMailboxPassword(random?: RandomByteSource): string
export function validateBrokerRotation(value: unknown): BrokerRotation | null
export function stageRotationRecord(input: { handoffId: string; credentialId: string; credentialPath: string; newPassword: string; stagedAt: number }): StagedRotationRecord
export function validateStagedRecord(value: unknown): StagedRotationRecord | null
export function foldRotationOutcomes(records: StagedRotationRecord[], brokerRotations: BrokerRotation[], now?: number): { records: StagedRotationRecord[]; resolved: StagedRotationRecord[]; unresolved: StagedRotationRecord[] }
export function unresolvedNotice(records: StagedRotationRecord[], credentialId?: string | null, now?: number): Array<{ handoffId: string; credentialPath: string; stagedAt: number; hoursWaiting: number }>
export function toDurableRecord(record: StagedRotationRecord): StagedRotationRecord
