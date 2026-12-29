import { parseAutoTypeSequence, type AutoTypeStep } from '../../core/autoType'
import { generateTotp, totpConfigFromField } from '../../core/totp'
import type { AutoTypeRule, CredentialField } from '../../core/types'
import type { VaultEntry } from './types'

export const DEFAULT_DESKTOP_AUTO_TYPE_SEQUENCE = '{USERNAME}{TAB}{PASSWORD}{ENTER}'

export type DesktopAutoTypeStep =
  | { type: 'text'; value: string }
  | { type: 'key'; key: 'tab' | 'enter' }
  | { type: 'wait'; milliseconds: number }

export interface DesktopAutoTypeMatch {
  entry: VaultEntry
  rule: AutoTypeRule
}

export interface DesktopAutoTypeTarget {
  targetHwnd: string
  title: string
  executableName: string
}

const PENDING_TARGET_MILLISECONDS = 120_000
let pendingTarget: { target: DesktopAutoTypeTarget; expiresAt: number } | null = null

export function rememberDesktopAutoTypeTarget(target: DesktopAutoTypeTarget, nowMs = Date.now()): void {
  pendingTarget = {
    target: { targetHwnd: target.targetHwnd, title: target.title, executableName: target.executableName },
    expiresAt: nowMs + PENDING_TARGET_MILLISECONDS,
  }
}

export function readPendingDesktopAutoTypeTarget(nowMs = Date.now()): DesktopAutoTypeTarget | null {
  if (!pendingTarget || nowMs >= pendingTarget.expiresAt) {
    pendingTarget = null
    return null
  }
  return { ...pendingTarget.target }
}

export function clearPendingDesktopAutoTypeTarget(): void {
  pendingTarget = null
}

function escapedPattern(pattern: string): string {
  return pattern.replace(/[|\\{}()[\]^$+?.]/gu, '\\$&').replaceAll('*', '.*')
}

export function windowTitleMatches(pattern: string, title: string): boolean {
  if (!pattern || pattern.length > 512 || title.length > 32_768) return false
  return new RegExp(`^${escapedPattern(pattern)}$`, 'iu').test(title)
}

export function findDesktopAutoTypeMatches(entries: readonly VaultEntry[], windowTitle: string): DesktopAutoTypeMatch[] {
  const matches: DesktopAutoTypeMatch[] = []
  for (const entry of entries) {
    if (entry.kind !== 'login' || entry.archived) continue
    const rule = entry.autoTypeRules?.find(candidate => candidate.enabled && candidate.windowTitle !== undefined &&
      windowTitleMatches(candidate.windowTitle, windowTitle))
    if (rule) matches.push({ entry, rule })
  }
  return matches
}

export function desktopAutoTypeRuleForEntry(
  matches: readonly DesktopAutoTypeMatch[],
  entry: VaultEntry,
): AutoTypeRule | undefined {
  return matches.find(match => match.entry.id === entry.id && match.entry.space === entry.space)?.rule
}

function requiredField(entry: VaultEntry, purpose: CredentialField['purpose'], label?: string): string {
  const matches = entry.fields.filter(field => field.purpose === purpose && field.autofill &&
    (label === undefined || field.label === label))
  if (matches.length !== 1 || !matches[0]!.value) throw new Error('AUTO_TYPE_FIELD_NOT_FOUND')
  return matches[0]!.value
}

async function insertedValue(entry: VaultEntry, step: Extract<AutoTypeStep, { type: 'insert' }>, nowMs: number): Promise<string> {
  if (step.purpose === 'username') return requiredField(entry, 'username')
  if (step.purpose === 'password') return requiredField(entry, 'password')
  if (step.purpose === 'extra') {
    const matches = entry.fields.filter(field => field.label === step.label && field.autofill && field.value)
    if (matches.length !== 1) throw new Error('AUTO_TYPE_FIELD_NOT_FOUND')
    return matches[0]!.value
  }
  const config = totpConfigFromField(requiredField(entry, 'otp-secret'))
  if (!config) throw new Error('TOTP_SETTING_INVALID')
  return (await generateTotp(config, nowMs)).code
}

/** Resolves one entry into the single native command payload. Values exist only in the returned local payload. */
export async function buildDesktopAutoTypeSteps(
  entry: VaultEntry,
  selectedRule?: AutoTypeRule,
  nowMs = Date.now(),
): Promise<DesktopAutoTypeStep[]> {
  const rule = selectedRule ?? entry.autoTypeRules?.find(candidate => candidate.enabled)
  const parsed = parseAutoTypeSequence(rule?.sequence || DEFAULT_DESKTOP_AUTO_TYPE_SEQUENCE)
  const steps: DesktopAutoTypeStep[] = []
  for (const step of parsed) {
    if (step.type === 'insert') steps.push({ type: 'text', value: await insertedValue(entry, step, nowMs) })
    else if (step.type === 'tab') steps.push({ type: 'key', key: 'tab' })
    else if (step.type === 'wait') steps.push(step)
    else steps.push({ type: 'key', key: 'enter' })
  }
  return steps
}
