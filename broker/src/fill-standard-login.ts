// STANDARD_LOGIN: unique visible username + password + submit in the top frame.
// This module only classifies; it never sees credential values.

export interface StandardLoginProbe {
  usernameCount: number
  passwordCount: number
  submitCount: number
  hasTotpField: boolean
}

export type StandardLoginDecision =
  | { kind: 'STANDARD_LOGIN' }
  | { kind: 'MACRO_REQUIRED' }

export function decideStandardLogin(probe: StandardLoginProbe): StandardLoginDecision {
  if (probe.hasTotpField) return { kind: 'MACRO_REQUIRED' }
  if (probe.usernameCount === 1 && probe.passwordCount === 1 && probe.submitCount === 1) {
    return { kind: 'STANDARD_LOGIN' }
  }
  return { kind: 'MACRO_REQUIRED' }
}
