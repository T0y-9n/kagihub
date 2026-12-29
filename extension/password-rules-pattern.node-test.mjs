import test from 'node:test'
import assert from 'node:assert/strict'
import { generatePasswordForRules, parsePasswordRules } from './password-rules.js'

test('a site pattern that can stall the matcher is refused, and ordinary ones are kept', () => {
  for (const pattern of ['(a+)+b', '(?:a|a)*b', '((a{2,})x?)*', 'a'.repeat(300)]) {
    assert.notEqual(parsePasswordRules('allowed: [a]; minlength: 40', { pattern }).error, '', pattern)
  }
  for (const pattern of ['(?=.*[a-z])(?=.*\\d).{8,}', '[A-Za-z0-9\\(+\\)*]{8,64}', '(?:[a-z]\\d)+[a-z0-9]*', '\\(a+\\)+.*', '(?:.{8}|.{20})', '(?:[a-z]{4}-){3}[a-z]{4}']) {
    assert.equal(parsePasswordRules('', { pattern }).error, '', pattern)
  }
})

test('looking for a password that fits a slow pattern stops after about a second', () => {
  const slow = parsePasswordRules('allowed: [a]; minlength: 60', { pattern: '(?=a*a*a*a*c).*' })
  assert.equal(slow.error, '')
  const started = performance.now()
  assert.throws(() => generatePasswordForRules(slow))
  assert.ok(performance.now() - started < 3000)
})
