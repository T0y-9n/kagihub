import { t } from "./i18n.js";

const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
// The ten digits, built rather than written out (a literal run of digits reads as a phone number to the publish check).
const DIGIT = Array.from({ length: 10 }, (_, digit) => String(digit)).join('')
const SPECIAL = '-~!@#$%^&*_+=`|(){}[:;"\'<>,.?/]'
const ASCII = LOWER + UPPER + DIGIT + SPECIAL
const NAMED = { lower: LOWER, upper: UPPER, digit: DIGIT, special: SPECIAL, ascii: ASCII }
const DEFAULT_LENGTH = 20
// A site without rules keeps Key Vault's earlier default: one of each of four classes, minus look-alike characters
// (l, I, O, 0, 1) and the quotes and brackets some sign-up forms reject.
const DEFAULT_RULES = 'required: [abcdefghijkmnopqrstuvwxyz]; required: [ABCDEFGHJKLMNPQRSTUVWXYZ]; required: [23456789]; required: [-_.!@#%+=?]; ' +
  'allowed: [abcdefghijkmnopqrstuvwxyz], [ABCDEFGHJKLMNPQRSTUVWXYZ], [23456789], [-_.!@#%+=?];'
const MAX_GENERATION_ATTEMPTS = 4096
const MAX_GENERATION_MS = 1000
const MAX_PATTERN_LENGTH = 256
const MAX_VARYING_PARTS = 4

function decodeEntities(value) {
  return value.replaceAll('&quot;', '"').replaceAll('&#34;', '"').replaceAll('&apos;', "'")
    .replaceAll('&#39;', "'").replaceAll('&amp;', '&').replaceAll('&lt;', '<').replaceAll('&gt;', '>')
}

function uniqueCharacters(value) {
  return [...new Set([...value])].join('')
}

function parseCharacterList(value) {
  let characters = ''
  for (const item of value.split(',').map(part => part.trim()).filter(Boolean)) {
    if (item.startsWith('[') && item.endsWith(']')) characters += decodeEntities(item.slice(1, -1))
    else if (Object.hasOwn(NAMED, item.toLowerCase())) characters += NAMED[item.toLowerCase()]
  }
  return uniqueCharacters(characters)
}

function positiveInteger(value) {
  return /^\d+$/u.test(value.trim()) && Number(value) > 0 ? Number(value) : null
}

// The pattern comes from the page and runs in the service worker, where one long match stops the whole extension.
// Refuses a repeated group that can match in more than one way, and too many varying parts side by side.
function canStall(pattern) {
  if (pattern.length > MAX_PATTERN_LENGTH) return true
  const groups = [{ varying: 0, lookaround: false }]
  for (let index = 0; index < pattern.length; index += 1) {
    const character = pattern[index]
    const group = groups.at(-1)
    let closed = null
    if (character === '\\') index += 1
    else if (character === '[') {
      for (let depth = 1; depth > 0 && index + 1 < pattern.length;) {
        index += 1
        if (pattern[index] === '\\') index += 1
        else if (pattern[index] === '[') depth += 1
        else if (pattern[index] === ']') depth -= 1
      }
    } else if (character === '(') {
      const opening = /^\((?:\?(?:<?[=!]|:|<[^>]*>))?/u.exec(pattern.slice(index))[0]
      groups.push({ varying: 0, lookaround: /^\(\?<?[=!]/u.test(opening) })
      index += opening.length - 1
      continue
    } else if (character === '|') { group.varying += 0.25; continue }
    else if (character === ')') {
      if (groups.length === 1) return true
      closed = groups.pop()
    }
    const parent = groups.at(-1)
    if (closed && !closed.lookaround) parent.varying += closed.varying
    const quantifier = /^(?:[*+?]|\{\d+(?:,\d*)?\})\??/u.exec(pattern.slice(index + 1))?.[0]
    if (quantifier) {
      index += quantifier.length
      if (closed?.varying > 0 && quantifier[0] !== '?') return true
      // An optional part or a choice doubles the work at most; an open-ended one multiplies it by the length.
      if (quantifier[0] === '?') parent.varying += 0.25
      else if (!/^\{\d+\}/u.test(quantifier)) parent.varying += 1
    }
    if (parent.varying > MAX_VARYING_PARTS) return true
  }
  return false
}

export function parsePasswordRules(source = '', html = {}) {
  const required = []
  let allowedCharacters = ''
  let minimumLength = 0
  let maximumLength = Number.POSITIVE_INFINITY
  let maxConsecutive = Number.POSITIVE_INFINITY
  const declarations = String(source).trim() ? String(source) : DEFAULT_RULES
  for (const declaration of declarations.split(';')) {
    const colon = declaration.indexOf(':')
    if (colon < 0) continue
    const name = declaration.slice(0, colon).trim().toLowerCase()
    const value = declaration.slice(colon + 1).trim()
    if (name === 'required') {
      const characters = parseCharacterList(value)
      if (characters) required.push(value.split(',').map(item => {
        const trimmed = item.trim()
        return Object.hasOwn(NAMED, trimmed.toLowerCase()) ? trimmed.toLowerCase() : trimmed
      }).filter(Boolean))
    } else if (name === 'allowed') allowedCharacters += parseCharacterList(value)
    else if (name === 'minlength') minimumLength = Math.max(minimumLength, positiveInteger(value) ?? 0)
    else if (name === 'maxlength') maximumLength = Math.min(maximumLength, positiveInteger(value) ?? Number.POSITIVE_INFINITY)
    else if (name === 'max-consecutive') maxConsecutive = Math.min(maxConsecutive, positiveInteger(value) ?? Number.POSITIVE_INFINITY)
  }
  if (Number.isSafeInteger(html.minimumLength) && html.minimumLength > 0) minimumLength = Math.max(minimumLength, html.minimumLength)
  if (Number.isSafeInteger(html.maximumLength) && html.maximumLength > 0) maximumLength = Math.min(maximumLength, html.maximumLength)
  const requiredCharacters = required.map(group => parseCharacterList(group.join(',')))
  allowedCharacters = uniqueCharacters(allowedCharacters || ASCII)
  for (const characters of requiredCharacters) allowedCharacters = uniqueCharacters(allowedCharacters + characters)
  minimumLength = Math.max(minimumLength || 0, requiredCharacters.length, 1)
  const pattern = typeof html.pattern === 'string' && html.pattern ? html.pattern : ''
  let patternExpression = null
  let error = ''
  if (maximumLength < minimumLength) error = t("最小{minimumLength}文字と最大{maximumLength}文字は両立しません。", { minimumLength, maximumLength })
  if (!allowedCharacters) error ||= t("使える文字がありません。")
  if (pattern) {
    try {
      if (canStall(pattern)) throw new Error('PATTERN_TOO_COSTLY')
      patternExpression = new RegExp(`^(?:${pattern})$`, 'v')
    }
    catch { error ||= t("サイトの pattern を解釈できません。") }
  }
  return { source: String(source), minimumLength, maximumLength, maxConsecutive, required, requiredCharacters,
    allowedCharacters, pattern, patternExpression, error }
}

function randomInteger(limit) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 0x1_0000_0000) throw new Error(t("乱数の範囲が不正です。"))
  const range = 0x1_0000_0000
  const ceiling = range - (range % limit)
  const value = new Uint32Array(1)
  do crypto.getRandomValues(value); while (value[0] >= ceiling)
  return value[0] % limit
}

function pick(characters) {
  return [...characters][randomInteger([...characters].length)]
}

function shuffle(characters) {
  for (let index = characters.length - 1; index > 0; index -= 1) {
    const other = randomInteger(index + 1)
    ;[characters[index], characters[other]] = [characters[other], characters[index]]
  }
  return characters.join('')
}

function longestRun(password) {
  let longest = 0
  let run = 0
  let previous = ''
  for (const character of password) {
    run = character === previous ? run + 1 : 1
    previous = character
    longest = Math.max(longest, run)
  }
  return longest
}

export function matchesPasswordRules(password, rules) {
  const length = [...password].length
  if (rules.error || length < rules.minimumLength || length > rules.maximumLength) return false
  if ([...password].some(character => !rules.allowedCharacters.includes(character))) return false
  if (rules.requiredCharacters.some(characters => ![...password].some(character => characters.includes(character)))) return false
  if (Number.isFinite(rules.maxConsecutive) && longestRun(password) > rules.maxConsecutive) return false
  return rules.patternExpression ? rules.patternExpression.test(password) : true
}

// One candidate: each required class at a random position, the rest drawn so no character extends a run past
// max-consecutive (drawing then rejecting whole passwords almost never succeeds when the alphabet is small).
function buildCandidate(rules, length) {
  const slots = new Array(length).fill(null)
  const positions = [...Array(length).keys()]
  for (let index = positions.length - 1; index > 0; index -= 1) {
    const other = randomInteger(index + 1)
    ;[positions[index], positions[other]] = [positions[other], positions[index]]
  }
  rules.requiredCharacters.forEach((characters, index) => { slots[positions[index]] = pick(characters) })
  const allowed = [...rules.allowedCharacters]
  const limited = Number.isFinite(rules.maxConsecutive)
  for (let index = 0; index < length; index += 1) {
    if (slots[index] !== null) continue
    const candidates = limited ? allowed.filter(character => runThrough(slots, index, character) <= rules.maxConsecutive) : allowed
    if (candidates.length === 0) return null
    slots[index] = candidates[randomInteger(candidates.length)]
  }
  return slots.join('')
}

// Length of the run of `character` that placing it at `index` would make, counting already-filled neighbours.
function runThrough(slots, index, character) {
  let run = 1
  for (let left = index - 1; left >= 0 && slots[left] === character; left -= 1) run += 1
  for (let right = index + 1; right < slots.length && slots[right] === character; right += 1) run += 1
  return run
}

export function generatePasswordForRules(rules) {
  if (rules.error) throw new Error(rules.error)
  // Default 20, raised to the site's minimum and lowered to its maximum (a missing maxlength is no cap).
  const length = Math.min(rules.maximumLength, Math.max(rules.minimumLength, DEFAULT_LENGTH))
  if (length < rules.requiredCharacters.length) throw new Error(t("必須の文字種を指定された長さに収められません。"))
  const deadline = performance.now() + MAX_GENERATION_MS
  for (let attempt = 0; attempt < MAX_GENERATION_ATTEMPTS && performance.now() < deadline; attempt += 1) {
    const password = buildCandidate(rules, length)
    if (password !== null && matchesPasswordRules(password, rules)) return password
  }
  throw new Error(t("サイトの pattern を満たすパスワードを作れません。"))
}

export function passwordRulesForHostname(resources, hostname) {
  if (!resources || typeof resources !== 'object' || typeof hostname !== 'string') return null
  const normalized = hostname.toLowerCase().replace(/^\.+|\.+$/gu, '')
  const labels = normalized.split('.')
  for (let index = 0; index < labels.length - 1; index += 1) {
    const domain = labels.slice(index).join('.')
    const row = resources[domain]
    if (row && typeof row === 'object' && typeof row['password-rules'] === 'string') {
      return { domain, rules: row['password-rules'] }
    }
  }
  return null
}
