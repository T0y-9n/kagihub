import { validateAutoTypeRule } from '../../core/autoType'
import type { AutoTypeRule, CredentialField, UrlRule, VaultEntry as CoreVaultEntry } from '../../core/types'
import { t } from '../../i18n/translate.ts'

export interface EntryAutoTypeInput {
  sequence: string
  url: string
  windowTitle?: string
  username: string
  password: string
  totp?: string
  idpOrigins?: string[]
  /** The entry's additional fields as edited; {S:label} must name exactly one of them marked "Fill on the
   * site". */
  additionalFields?: CredentialField[]
  existingRule?: AutoTypeRule
  existingUrlRules?: UrlRule[]
  newRuleId: string
  newUrlRuleId: string
}

export interface PreparedEntryAutoType {
  rule?: AutoTypeRule
  urlRules?: UrlRule[]
  error: string | null
}

function validationMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : ''
  // {S:label} first: a field name may itself contain words such as "password".
  const named = /^Auto-Type \{S:(.+)\} requires one additional field/u.exec(message)
  if (named) {
    return t('{S:{value}} を使うには、「{value}」という名前の追加欄をひとつだけ作り、「サイトへ入力する」に印を付けてください。', { value: named[1] })
  }
  if (/\{S:label\} needs a field name/u.test(message)) {
    return t('{S:欄の名前} の欄の名前は 1〜100 文字で、前後に空白を入れないでください。')
  }
  if (/URL|url rule/u.test(message)) {
    return t('Auto-Typeには、認証情報やクエリを含まないHTTPSの完全一致URL、またはroot以外のpath-prefixが必要です。')
  }
  if (/totp/u.test(message)) {
    return t('{TOTP} を使うには、ワンタイムコード (TOTP) の秘密鍵を登録してください。')
  }
  if (/credential field|username|password/u.test(message)) {
    return t('マクロで使うログインIDまたはパスワードの入力欄を登録してください。')
  }
  if (/IdP origin/u.test(message)) {
    return t('IdP originは https://accounts.google.com のような、パスやクエリを含まないHTTPS originだけです。')
  }
  if (/stages/u.test(message)) {
    return t('{ENTER}／{NEXT} で区切る段数は最大4段です。')
  }
  return t('形式が正しくありません。使えるのは {USERNAME}、{PASSWORD}、{TOTP}、{S:欄の名前}、{TAB}、{WAIT:250}、{ENTER}、{NEXT} だけです。')
}

/** Builds and validates the single Auto-Type rule supported by the PWA editor. */
export function prepareEntryAutoType(input: EntryAutoTypeInput): PreparedEntryAutoType {
  const url = input.url.trim()
  const windowTitle = input.windowTitle?.trim() ?? ''
  const hadUrlRules = input.existingUrlRules !== undefined
  const urlRules = input.existingUrlRules?.map((rule) => ({ ...rule })) ?? []
  const scopeId = input.existingRule?.urlRuleId ?? urlRules[0]?.id ?? input.newUrlRuleId

  if (url) {
    if (urlRules.length > 0) urlRules[0] = { ...urlRules[0]!, url }
    else urlRules.push({ id: scopeId, url, mode: 'exact' })
  } else {
    urlRules.length = 0
  }

  const persistedUrlRules = hadUrlRules || !input.existingRule ? urlRules : undefined
  const sequence = input.sequence.trim() || (windowTitle ? '{USERNAME}{TAB}{PASSWORD}{ENTER}' : '')
  if (!sequence) return { urlRules: persistedUrlRules, error: null }

  const rule: AutoTypeRule = {
    id: input.existingRule?.id ?? input.newRuleId,
    ...(url ? { urlRuleId: scopeId } : {}),
    ...(windowTitle ? { windowTitle } : {}),
    sequence,
    enabled: input.existingRule?.enabled ?? true,
  }
  if (input.existingRule && input.existingUrlRules && urlRules[0]?.id !== input.existingRule.urlRuleId) {
    return { rule, urlRules, error: t('この画面では、先頭のURLに関連付けたAuto-Typeルールだけを編集できます。') }
  }

  const candidate: CoreVaultEntry = {
    id: 'entry-autotype-validation', parentId: null, kind: 'login', title: 'Auto-Type validation',
    urls: urlRules,
    ...(input.idpOrigins ? { idpOrigins: input.idpOrigins } : {}),
    fields: [
      { id: 'username', label: 'Username', purpose: 'username', value: input.username, sensitive: false, autofill: true },
      { id: 'password', label: 'Password', purpose: 'password', value: input.password, sensitive: true, autofill: true },
      ...(input.totp ? [{ id: 'otp', label: 'TOTP', purpose: 'otp-secret' as const, value: input.totp, sensitive: true, autofill: true }] : []),
      // Only names, purposes and the site mark are checked; values are not needed for validation.
      ...(input.additionalFields ?? []).map((field) => ({ ...field, value: '' })),
    ],
    autoTypeRules: [rule], tags: [], favorite: false, createdAt: '', updatedAt: '', updatedByDeviceId: '', revision: 1,
  }
  try {
    validateAutoTypeRule(rule, candidate)
    return { rule, urlRules: persistedUrlRules, error: null }
  } catch (error) {
    return { rule, urlRules: persistedUrlRules, error: validationMessage(error) }
  }
}
