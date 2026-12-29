import { formatDay, passwordAge } from './passwordAge'
import { estimatePasswordBits, passphraseWordCount, type PasswordPatternKind } from './passwordQuality'
import type { SpaceKind, VaultEntry } from '../vault/types'
import { entryField, getIndexedEntryPath } from '../vault/types'
import { resolveEntryReferences, resolveUsableEntryReferences, type FieldReferenceOptions } from '../vault/fieldReferences'
// One implementation of the generation algorithm for the whole repo: the extension service worker cannot
// load TypeScript, so the shared core lives next to it as plain JS and is typed by password-rotation.d.ts.
import { generateFromClasses } from '../../../extension/password-rotation.js'
import { t, tKey } from '../../i18n/translate'
import { isAuditIgnored } from './securityAudit'
import { areSimilarPasswords } from './similarPasswords'

export interface PasswordGeneratorOptions {
  length: number
  lowercase: boolean
  uppercase: boolean
  numbers: boolean
  symbols: boolean
  excludeSimilar: boolean
  excludedCharacters?: string
  symbolCharacters?: string
}

export type RandomByteSource = (length: number) => Uint8Array

const CHARACTERS = {
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  numbers: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{}:,.?',
}

// '|' sits with 1/I/l: in many fonts it is the same upright stroke (KeePassXC counts it as a look-alike too).
const SIMILAR_CHARACTERS = new Set(['0', 'O', 'o', '1', 'I', 'l', '|'])

function alphabet(characters: string, excludeSimilar: boolean, excludedCharacters: ReadonlySet<string>): string {
  return Array.from(characters).filter((character) => !(excludeSimilar && SIMILAR_CHARACTERS.has(character)) && !excludedCharacters.has(character)).join('')
}

/** The alphabets the generator draws from, one per selected class, after look-alikes and exclusions are removed. */
function selectedClasses(options: PasswordGeneratorOptions): string[] {
  if (!Number.isSafeInteger(options.length) || options.length < 12 || options.length > 64) throw new Error(t('パスワードの長さは12〜64文字にしてください。'))
  const excludedCharacters = new Set(Array.from(options.excludedCharacters ?? ''))
  // Typed symbols: whitespace never belongs in a password, and a symbol typed twice must not be
  // picked twice as often.
  const symbolCharacters = [...new Set(Array.from(options.symbolCharacters ?? CHARACTERS.symbols))].filter((character) => !/\s/u.test(character)).join('')
  const classes = [
    [t('小文字'), options.lowercase, CHARACTERS.lowercase],
    [t('大文字'), options.uppercase, CHARACTERS.uppercase],
    [t('数字'), options.numbers, CHARACTERS.numbers],
    [t('記号'), options.symbols && symbolCharacters.length > 0, symbolCharacters],
  ] as const
  const selected = classes.filter(([, enabled]) => enabled).map(([label, , characters]) => {
    const available = alphabet(characters, options.excludeSimilar, excludedCharacters)
    if (!available) throw new Error(t('{label}で使える文字がありません。除く文字を見直してください。', { label }))
    return available
  })
  if (selected.length === 0) throw new Error(t('文字種を1つ以上選んでください。'))
  return selected
}

export function generateStrongPassword(options: PasswordGeneratorOptions, random: RandomByteSource = (length) => crypto.getRandomValues(new Uint8Array(length))): string {
  return generateFromClasses(selectedClasses(options), options.length, random)
}

/**
 * Strength in bits: log2 of how many strings of this length over the drawn alphabet hold at least one character
 * of every selected class (inclusion-exclusion over the classes). This is what an attacker who knows the
 * settings has to search; a plain length x log2(alphabet) would also count strings the generator never makes.
 */
export function passwordBits(options: PasswordGeneratorOptions): number {
  const classes = selectedClasses(options)
  const union = [...new Set(classes.flatMap((characters) => Array.from(characters)))]
  let count = 0
  for (let mask = 0; mask < 2 ** classes.length; mask += 1) {
    const missing = new Set(classes.filter((_, index) => mask & (1 << index)).flatMap((characters) => Array.from(characters)))
    const size = union.filter((character) => !missing.has(character)).length
    const missingClasses = classes.filter((_, index) => mask & (1 << index)).length
    count += (missingClasses % 2 === 0 ? 1 : -1) * size ** options.length
  }
  return Math.log2(count)
}

/** Strength in bits of a PIN: every digit is drawn uniformly from ten. */
export function pinBits(length: number): number {
  if (!Number.isSafeInteger(length) || length < 4 || length > 12) throw new Error(t('暗証番号の長さは4〜12桁にしてください。'))
  return length * Math.log2(10)
}

export function generatePin(length: number, random: RandomByteSource = (size) => crypto.getRandomValues(new Uint8Array(size))): string {
  if (!Number.isSafeInteger(length) || length < 4 || length > 12) throw new Error(t('暗証番号の長さは4〜12桁にしてください。'))
  return generateFromClasses([CHARACTERS.numbers], length, random)
}

export type PasswordStrength = 'empty' | 'weak' | 'fair' | 'strong'

export interface PasswordAssessment {
  strength: PasswordStrength
  label: string
  explanation: string
  /** One line naming the patterns that lowered the tier (never the value). Absent when no pattern lowered it. */
  reason?: string
}

const COMMON_PASSWORDS = new Set(['password', 'password1', 'qwerty', 'qwerty123', '12345678', '123456789', 'admin', 'letmein', 'welcome'])

/** Below this many pattern-aware bits a password is weak (KeePassXC's "poor" line). */
const WEAK_BELOW_BITS = 40
/** Below this many pattern-aware bits a password is at most fair, however long and mixed it looks. */
const STRONG_FROM_BITS = 50
/** Five words drawn from the generator's list are about 65 bits, more than the line above asks for. */
const STRONG_FROM_WORDS = 5

const PATTERN_REASONS: Record<PasswordPatternKind, string> = {
  dictionary: tKey('よくある語'),
  keyboard: tKey('キーボードの並び'),
  repeat: tKey('同じ字や塊の繰り返し'),
  sequence: tKey('連続した字（abcd・1234 など）'),
  date: tKey('日付や年'),
}

function patternReason(kinds: readonly PasswordPatternKind[]): string {
  const order = Object.keys(PATTERN_REASONS) as PasswordPatternKind[]
  return t('{reasons}を含みます。', { reasons: order.filter(kind => kinds.includes(kind)).map(kind => t(PATTERN_REASONS[kind])).join(t('・')) })
}

/** The tier from length and character classes alone. */
function assessByClasses(password: string): PasswordAssessment {
  const length = Array.from(password).length
  const categories = [/[a-z]/u, /[A-Z]/u, /[0-9]/u, /[^a-zA-Z0-9]/u].filter((pattern) => pattern.test(password)).length
  if (COMMON_PASSWORDS.has(password.toLocaleLowerCase('en-US')) || /^(.)\1+$/u.test(password) || length < 10) {
    return { strength: 'weak', label: t('弱い'), explanation: t('短い、または推測されやすいパスワードです。') }
  }
  if (length >= 14 && categories >= 3) return { strength: 'strong', label: t('強い'), explanation: t('十分な長さと文字種があります。') }
  if (length >= 12 && categories >= 2) return { strength: 'fair', label: t('改善できます'), explanation: t('14文字以上で文字種を増やすと、より安全です。') }
  return { strength: 'weak', label: t('弱い'), explanation: t('12文字以上にして、文字種を増やしてください。') }
}

/**
 * The tier is the lower of two readings: length and character classes, and the pattern-aware bits from
 * passwordQuality.ts. Patterns only ever lower a tier, so the class rules stay the ceiling. The one exception is
 * a passphrase of list words, which is strong through its words and not through its character classes.
 */
export function assessPassword(password: string): PasswordAssessment {
  if (!password) return { strength: 'empty', label: t('未登録'), explanation: t('パスワードが登録されていません。') }
  const byClasses = assessByClasses(password)
  if (byClasses.strength === 'weak') return byClasses
  const estimate = estimatePasswordBits(password)
  const kinds = estimate.patterns.map(pattern => pattern.kind)
  if (estimate.bits < WEAK_BELOW_BITS) {
    return { strength: 'weak', label: t('弱い'), explanation: t('決まった型の並びは、少ない試行で当てられます。'), reason: patternReason(kinds) }
  }
  if (byClasses.strength === 'strong' && estimate.bits < STRONG_FROM_BITS) {
    return { strength: 'fair', label: t('改善できます'), explanation: t('型の並びを避け、ランダムな文字を増やすと、より安全です。'), reason: patternReason(kinds) }
  }
  if (byClasses.strength === 'fair' && passphraseWordCount(password) >= STRONG_FROM_WORDS) {
    return { strength: 'strong', label: t('強い'), explanation: t('十分な数の単語を並べたパスフレーズです。') }
  }
  return byClasses
}

export interface SecurityFinding {
  code: 'weak-password' | 'reused-password' | 'similar-password' | 'http-url' | 'password-expired' | 'password-due-soon' | 'site-breach' | 'two-factor-available'
  level: 'warning' | 'danger'
  title: string
  detail: string
  relatedPaths?: string[]
  /** A public help page about the finding (never a vault address). */
  link?: string
}

const spaceLabels: Record<SpaceKind, string> = { shared: tKey('共有'), personal: tKey('個人') }

export function indexBySpace(entries: readonly VaultEntry[]) {
  const index: Record<SpaceKind, Map<string, VaultEntry>> = { shared: new Map(), personal: new Map() }
  for (const entry of entries) {
    if (!entry.archived && (entry.kind === 'login' || entry.kind === 'group')) index[entry.space].set(entry.id, entry)
  }
  return index
}

export function completePath(index: ReturnType<typeof indexBySpace>, entry: VaultEntry): string {
  return [t(spaceLabels[entry.space]), ...getIndexedEntryPath(index[entry.space], entry.id).map(item => item.title)].join(' / ')
}

export interface PasswordAuditRow {
  space: SpaceKind
  id: string
  path: string
  strength: PasswordStrength
  reuseCount: number
}

export function buildPasswordAudit(entries: readonly VaultEntry[]): PasswordAuditRow[] {
  entries = resolveUsableEntryReferences(entries)
  const logins = entries.filter(entry => !entry.archived && entry.kind === 'login' && !entry.signInWith)
  const counts = new Map<string, number>()
  for (const login of logins) {
    const password = entryField(login, 'password')
    if (password) counts.set(password, (counts.get(password) ?? 0) + 1)
  }
  const index = indexBySpace(entries)
  const rows: PasswordAuditRow[] = []
  for (const login of logins) {
    const password = entryField(login, 'password')
    const { strength } = assessPassword(password)
    const reuseCount = password ? (counts.get(password) ?? 1) - 1 : 0
    if (reuseCount || strength === 'weak' || strength === 'empty') {
      rows.push({ space: login.space, id: login.id, path: completePath(index, login), strength, reuseCount })
    }
  }
  return rows
}

export function findEntrySecurityIssues(
  entry: VaultEntry,
  allEntries: VaultEntry[],
  now: Date = new Date(),
  referenceOptions: Omit<FieldReferenceOptions, 'source'> = {},
): SecurityFinding[] {
  const storedEntries = allEntries
  allEntries = resolveUsableEntryReferences(storedEntries, referenceOptions)
  const resolved = allEntries.find((candidate) => candidate.id === entry.id && candidate.space === entry.space)
  if (resolved) entry = resolved
  else {
    try { entry = resolveEntryReferences(entry, storedEntries, referenceOptions) }
    catch { return [] }
  }
  if (entry.archived || entry.kind !== 'login') return []
  const findings: SecurityFinding[] = []
  if (!entry.signInWith) {
    const password = entryField(entry, 'password')
    const assessment = assessPassword(password)
    if (assessment.strength === 'empty' || assessment.strength === 'weak') findings.push({ code: 'weak-password', level: 'danger', title: assessment.strength === 'empty' ? t('パスワード未登録') : t('弱いパスワード'), detail: assessment.explanation })
    const reused = password ? allEntries.filter(candidate => !candidate.archived && candidate.kind === 'login' && !candidate.signInWith
      && (candidate.space !== entry.space || candidate.id !== entry.id) && entryField(candidate, 'password') === password) : []
    if (reused.length > 0) {
      const index = indexBySpace(allEntries)
      findings.push({ code: 'reused-password', level: 'danger', title: t('使い回しているパスワード'), detail: t('ほかの{reusedCount}件でも同じパスワードを使用しています。', { reusedCount: reused.length }), relatedPaths: reused.map(candidate => completePath(index, candidate)) })
    }
    // The same check as the security dialog's similar-password list (KeePass Find Similar Passwords), for this one item.
    // Identical values are left to reused-password above; items taken out of the similar audit neither warn nor count.
    const similar = password && !isAuditIgnored(entry, 'similar') ? allEntries.filter(candidate => !candidate.archived && candidate.kind === 'login'
      && !candidate.signInWith && !isAuditIgnored(candidate, 'similar') && (candidate.space !== entry.space || candidate.id !== entry.id)
      && areSimilarPasswords(password, entryField(candidate, 'password'))) : []
    if (similar.length > 0) {
      const index = indexBySpace(allEntries)
      findings.push({ code: 'similar-password', level: 'warning', title: t('似たパスワード'),
        detail: t('ほかの{similarCount}件のパスワードと少ししか違いません。1 か所が漏れると、残りも当てられやすくなります。', { similarCount: similar.length }),
        relatedPaths: similar.map(candidate => completePath(index, candidate)) })
    }
    const age = passwordAge(entry, now)
    if (age?.state === 'expired') findings.push({ code: 'password-expired', level: 'danger', title: t('パスワードの更新期限を過ぎています'),
      detail: t('最後に変えた日（{formatDay}）から{maxAgeDays}日を{daysOver}日過ぎました。サイトでパスワードを変えてください。', { formatDay: formatDay(age.changedAt), maxAgeDays: age.maxAgeDays, daysOver: -age.daysLeft! }) })
    else if (age?.state === 'soon') findings.push({ code: 'password-due-soon', level: 'warning', title: t('もうすぐ更新期限です'),
      detail: t('あと{daysLeft}日で、最後に変えた日（{formatDay}）から{maxAgeDays}日になります。', { daysLeft: age.daysLeft!, formatDay: formatDay(age.changedAt), maxAgeDays: age.maxAgeDays }) })
  }
  if (entry.url) {
    try { if (new URL(entry.url).protocol === 'http:') findings.push({ code: 'http-url', level: 'warning', title: t('保護されていないHTTP URL'), detail: t('この接続では入力内容が暗号化されません。HTTPSのURLを確認してください。') }) }
    catch { /* URL validation is handled by the entry editor. */ }
  }
  return findings
}
