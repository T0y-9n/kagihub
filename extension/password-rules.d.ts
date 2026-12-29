export interface PasswordRuleInput {
  minimumLength?: number
  maximumLength?: number
  pattern?: string
}

export interface ParsedPasswordRules {
  source: string
  minimumLength: number
  maximumLength: number
  required: string[][]
  requiredCharacters: string[]
  allowedCharacters: string
  pattern: string
  patternExpression: RegExp | null
  maxConsecutive: number
  error: string
}

export function parsePasswordRules(source?: string, html?: PasswordRuleInput): ParsedPasswordRules
export function matchesPasswordRules(password: string, rules: ParsedPasswordRules): boolean
export function generatePasswordForRules(rules: ParsedPasswordRules): string
export function passwordRulesForHostname(resources: unknown, hostname: string): { domain: string; rules: string } | null
