import type { AutoTypeFieldPurpose, AutoTypeRule, FieldPurpose, UrlRule, VaultEntry } from './types'
import { normalizeUrl } from './url'

export const AUTO_TYPE_LIMITS = Object.freeze({
  maxRulesPerEntry: 8,
  maxSequenceLength: 512,
  maxSteps: 24,
  maxTabs: 4,
  minWaitMilliseconds: 50,
  maxWaitMilliseconds: 2_000,
  maxTotalWaitMilliseconds: 5_000,
  /** Stages = segments separated by {ENTER}/{NEXT}. Each submit needs one popup confirmation. */
  maxStages: 4,
  /** Wall-clock budget for a complete multi-stage execution in the extension. */
  maxExecutionMilliseconds: 60_000,
})

export type AutoTypeSubmitMode = 'enter' | 'next'

export type AutoTypeStep =
  | { type: 'insert'; purpose: AutoTypeFieldPurpose }
  /** {S:label}: one additional field the person marked to be typed into the site, matched by its exact label. */
  | { type: 'insert'; purpose: 'extra'; label: string }
  | { type: 'tab' }
  | { type: 'wait'; milliseconds: number }
  | { type: 'submit'; mode: AutoTypeSubmitMode }

export interface ValidatedAutoTypeRule {
  rule: AutoTypeRule
  urlRule?: UrlRule
  normalizedScopeUrl?: string
  steps: AutoTypeStep[]
}

export class AutoTypeDslError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'AutoTypeDslError'
  }
}

const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u
const RULE_KEYS = new Set(['id', 'urlRuleId', 'windowTitle', 'sequence', 'enabled'])
const INSERT_TOKENS: Record<string, AutoTypeFieldPurpose> = { USERNAME: 'username', PASSWORD: 'password', TOTP: 'totp' }
const SUBMIT_TOKENS: Record<string, AutoTypeSubmitMode> = { ENTER: 'enter', NEXT: 'next' }
/** Labels of {S:label}: 1-100 characters, no surrounding spaces, no control characters. */
const EXTRA_LABEL = /^(?![\s])[^\p{Cc}{}]{1,100}(?<![\s])$/u
/** Field purposes that keep their own tokens, so {S:label} never names them. */
const NOT_EXTRA_PURPOSES = new Set<FieldPurpose>(['username', 'password', 'email', 'otp-secret'])

function assertStepLimit(steps: readonly AutoTypeStep[]): void {
  if (steps.length > AUTO_TYPE_LIMITS.maxSteps) {
    throw new AutoTypeDslError(`Auto-Type sequence cannot exceed ${AUTO_TYPE_LIMITS.maxSteps} steps`)
  }
}

/**
 * Splits parsed steps into stages. A stage is the run of steps up to and
 * including one submit step ({ENTER}/{NEXT}); the final stage may end with an
 * insert instead. The extension confirms every submit in its popup before
 * executing it and re-detects fields after each stage transition.
 */
export function splitAutoTypeStages(steps: readonly AutoTypeStep[]): AutoTypeStep[][] {
  const stages: AutoTypeStep[][] = [[]]
  for (const step of steps) {
    stages[stages.length - 1]!.push(step)
    if (step.type === 'submit') stages.push([])
  }
  if (stages[stages.length - 1]!.length === 0) stages.pop()
  return stages
}

/**
 * Parses the complete, canonical Auto-Type DSL. No literal text is accepted,
 * so this function never turns the sequence itself into page input.
 *
 * Tokens: {USERNAME} {PASSWORD} {TOTP} {S:label} {TAB} {WAIT:ms} {ENTER} {NEXT}.
 * {ENTER} presses Enter in the current field; {NEXT} activates the form's
 * submit/next control. Both end a stage and require a human click in the
 * extension popup before they run.
 */
export function parseAutoTypeSequence(sequence: string): AutoTypeStep[] {
  if (typeof sequence !== 'string' || sequence.length === 0) {
    throw new AutoTypeDslError('Auto-Type sequence is required')
  }
  if (sequence.length > AUTO_TYPE_LIMITS.maxSequenceLength) {
    throw new AutoTypeDslError(`Auto-Type sequence cannot exceed ${AUTO_TYPE_LIMITS.maxSequenceLength} characters`)
  }

  const steps: AutoTypeStep[] = []
  const inserted = new Set<AutoTypeFieldPurpose>()
  const insertedLabels = new Set<string>()
  let index = 0
  let tabCount = 0
  let totalWait = 0
  let stageInserts = 0
  let stageTabs = 0
  let stageCount = 1

  while (index < sequence.length) {
    if (sequence[index] !== '{') throw new AutoTypeDslError('Auto-Type sequence contains literal or unsupported input')
    const close = sequence.indexOf('}', index + 1)
    if (close < 0) throw new AutoTypeDslError('Auto-Type sequence contains an unterminated token')
    const token = sequence.slice(index + 1, close)
    if (token.includes('{')) throw new AutoTypeDslError('Auto-Type sequence contains a nested token')

    if (token in INSERT_TOKENS) {
      const purpose = INSERT_TOKENS[token]!
      if (inserted.has(purpose)) throw new AutoTypeDslError(`Auto-Type ${token} token can be used only once`)
      if (stageInserts > 0 && stageTabs === 0) {
        throw new AutoTypeDslError('Auto-Type sequence must move focus before inserting a second credential field')
      }
      inserted.add(purpose)
      stageInserts += 1
      steps.push({ type: 'insert', purpose })
    } else if (token.startsWith('S:')) {
      const label = token.slice(2)
      if (!EXTRA_LABEL.test(label)) throw new AutoTypeDslError('Auto-Type {S:label} needs a field name of 1-100 characters')
      if (insertedLabels.has(label)) throw new AutoTypeDslError(`Auto-Type {S:${label}} token can be used only once`)
      if (stageInserts > 0 && stageTabs === 0) {
        throw new AutoTypeDslError('Auto-Type sequence must move focus before inserting a second credential field')
      }
      insertedLabels.add(label)
      stageInserts += 1
      steps.push({ type: 'insert', purpose: 'extra', label })
    } else if (token === 'TAB') {
      tabCount += 1
      stageTabs += 1
      if (tabCount > AUTO_TYPE_LIMITS.maxTabs) {
        throw new AutoTypeDslError(`Auto-Type sequence cannot use more than ${AUTO_TYPE_LIMITS.maxTabs} TAB steps`)
      }
      steps.push({ type: 'tab' })
    } else if (token in SUBMIT_TOKENS) {
      if (steps.findLast((step) => step.type !== 'wait')?.type !== 'insert') {
        throw new AutoTypeDslError(`Auto-Type ${token} must directly follow a credential field`)
      }
      stageCount += 1
      if (stageCount > AUTO_TYPE_LIMITS.maxStages) {
        throw new AutoTypeDslError(`Auto-Type sequence cannot exceed ${AUTO_TYPE_LIMITS.maxStages} stages`)
      }
      stageInserts = 0
      stageTabs = 0
      steps.push({ type: 'submit', mode: SUBMIT_TOKENS[token]! })
    } else {
      const wait = /^WAIT:([1-9][0-9]*)$/u.exec(token)
      if (!wait) throw new AutoTypeDslError('Auto-Type sequence contains an unsupported token')
      const milliseconds = Number(wait[1])
      if (!Number.isSafeInteger(milliseconds) ||
          milliseconds < AUTO_TYPE_LIMITS.minWaitMilliseconds ||
          milliseconds > AUTO_TYPE_LIMITS.maxWaitMilliseconds) {
        throw new AutoTypeDslError(
          `Auto-Type WAIT must be ${AUTO_TYPE_LIMITS.minWaitMilliseconds}-${AUTO_TYPE_LIMITS.maxWaitMilliseconds} milliseconds`,
        )
      }
      totalWait += milliseconds
      if (totalWait > AUTO_TYPE_LIMITS.maxTotalWaitMilliseconds) {
        throw new AutoTypeDslError(
          `Auto-Type total WAIT cannot exceed ${AUTO_TYPE_LIMITS.maxTotalWaitMilliseconds} milliseconds`,
        )
      }
      steps.push({ type: 'wait', milliseconds })
    }
    assertStepLimit(steps)
    index = close + 1
  }

  const last = steps.at(-1)
  if (steps[0]?.type !== 'insert' || (last?.type !== 'insert' && last?.type !== 'submit')) {
    throw new AutoTypeDslError('Auto-Type sequence must start with a credential field and end with a field or a submit step')
  }
  return steps
}

function parseRule(value: unknown): AutoTypeRule {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new AutoTypeDslError('Auto-Type rule must be an object')
  }
  const record = value as Record<string, unknown>
  if (Object.keys(record).some((key) => !RULE_KEYS.has(key))) {
    throw new AutoTypeDslError('Auto-Type rule contains missing or unsupported fields')
  }
  const urlRuleId = record.urlRuleId
  const windowTitle = record.windowTitle
  if (typeof record.id !== 'string' || !SAFE_ID.test(record.id) ||
      (urlRuleId !== undefined && (typeof urlRuleId !== 'string' || !SAFE_ID.test(urlRuleId))) ||
      (windowTitle !== undefined && (typeof windowTitle !== 'string' || windowTitle.length < 1 || windowTitle.length > 512 || /\p{Cc}/u.test(windowTitle))) ||
      (urlRuleId === undefined && windowTitle === undefined) ||
      typeof record.sequence !== 'string' || typeof record.enabled !== 'boolean') {
    if (windowTitle !== undefined && (typeof windowTitle !== 'string' || windowTitle.length < 1 || windowTitle.length > 512 || /\p{Cc}/u.test(windowTitle))) {
      throw new AutoTypeDslError('Auto-Type window title pattern is invalid')
    }
    throw new AutoTypeDslError('Auto-Type rule fields are invalid')
  }
  return {
    id: record.id,
    ...(urlRuleId === undefined ? {} : { urlRuleId }),
    ...(windowTitle === undefined ? {} : { windowTitle }),
    sequence: record.sequence,
    enabled: record.enabled,
  }
}

function validateScope(urlRule: UrlRule): string {
  if (urlRule.mode !== 'exact' && urlRule.mode !== 'path-prefix') {
    throw new AutoTypeDslError('Auto-Type URL scope must use exact or path-prefix matching')
  }
  let parsed: URL
  try {
    parsed = new URL(urlRule.url)
  } catch {
    throw new AutoTypeDslError('Auto-Type URL scope is invalid')
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.search || parsed.hash ||
      urlRule.url.includes('?') || urlRule.url.includes('#')) {
    throw new AutoTypeDslError('Auto-Type URL scope must be HTTPS without credentials, query, or fragment')
  }
  if (urlRule.mode === 'path-prefix' && parsed.pathname === '/') {
    throw new AutoTypeDslError('Auto-Type path-prefix scope must contain a non-root path')
  }
  return normalizeUrl(urlRule.url)
}

export function validateAutoTypeRule(value: unknown, entry: VaultEntry): ValidatedAutoTypeRule {
  const rule = parseRule(value)
  const matchingUrlRules = rule.urlRuleId === undefined ? [] : entry.urls.filter((candidate) => candidate.id === rule.urlRuleId)
  if (rule.urlRuleId !== undefined && matchingUrlRules.length !== 1) throw new AutoTypeDslError('Auto-Type rule must reference one existing URL rule')
  const steps = parseAutoTypeSequence(rule.sequence)
  for (const step of steps) {
    if (step.type !== 'insert') continue
    if (step.purpose === 'extra') {
      const named = entry.fields.filter((field) => field.label === step.label && field.autofill && !NOT_EXTRA_PURPOSES.has(field.purpose))
      if (named.length !== 1) {
        throw new AutoTypeDslError(`Auto-Type {S:${step.label}} requires one additional field with that name marked for sites`)
      }
      continue
    }
    const purpose = step.purpose
    const fieldPurpose: FieldPurpose = purpose === 'totp' ? 'otp-secret' : purpose
    const matchingFields = entry.fields.filter((field) => field.purpose === fieldPurpose && field.autofill)
    if (matchingFields.length !== 1) {
      throw new AutoTypeDslError(`Auto-Type ${purpose} requires one autofill-enabled credential field`)
    }
  }
  validateIdpOrigins(entry.idpOrigins)
  const urlRule = matchingUrlRules[0]
  return { rule, ...(urlRule ? { urlRule, normalizedScopeUrl: validateScope(urlRule) } : {}), steps }
}

export const MAX_IDP_ORIGINS = 10

/**
 * Normalizes identity-provider origins. Only HTTPS origins without path,
 * credentials, query, or fragment are accepted; the extension will let a
 * multi-stage Auto-Type continue only inside the rule origin plus this set.
 */
export function normalizeIdpOrigins(value: unknown): string[] {
  if (value === undefined) return []
  if (!Array.isArray(value)) throw new AutoTypeDslError('IdP origins must be an array')
  if (value.length > MAX_IDP_ORIGINS) throw new AutoTypeDslError(`An entry cannot have more than ${MAX_IDP_ORIGINS} IdP origins`)
  const origins = value.map((candidate) => {
    if (typeof candidate !== 'string' || candidate.length > 2048) throw new AutoTypeDslError('IdP origin must be a string')
    let parsed: URL
    try { parsed = new URL(candidate.trim()) } catch { throw new AutoTypeDslError('IdP origin is invalid') }
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.search || parsed.hash ||
        (parsed.pathname !== '/' && parsed.pathname !== '')) {
      throw new AutoTypeDslError('IdP origin must be an HTTPS origin without path, query, or fragment')
    }
    return parsed.origin
  })
  return [...new Set(origins)]
}

function validateIdpOrigins(value: unknown): void {
  normalizeIdpOrigins(value)
}

export function validateAutoTypeRules(entry: VaultEntry): ValidatedAutoTypeRule[] {
  const values: unknown = entry.autoTypeRules ?? []
  if (!Array.isArray(values)) throw new AutoTypeDslError('Auto-Type rules must be an array')
  if (values.length > AUTO_TYPE_LIMITS.maxRulesPerEntry) {
    throw new AutoTypeDslError(`An entry cannot have more than ${AUTO_TYPE_LIMITS.maxRulesPerEntry} Auto-Type rules`)
  }
  const validated = values.map((value) => validateAutoTypeRule(value, entry))
  if (new Set(validated.map(({ rule }) => rule.id)).size !== validated.length) {
    throw new AutoTypeDslError('Auto-Type rule IDs must be unique')
  }
  const urlRuleIds = validated.flatMap(({ rule }) => rule.urlRuleId === undefined ? [] : [rule.urlRuleId])
  if (new Set(urlRuleIds).size !== urlRuleIds.length) {
    throw new AutoTypeDslError('Only one Auto-Type rule is allowed for each URL scope')
  }
  return validated
}
