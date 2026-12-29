import { copyEntrySearchTerms } from '../../core/searchMetadata'
import { otpTypeFromField } from '../../core/totp'
import { isItemKind, isItemPurpose, itemFieldsFor, itemValuesFromEntry } from './itemKinds'
import type { CredentialField, EntryDraft, VaultEntry } from './types'
import { validatedRelatedIds } from './relatedItems'
import { validatedSignInWith } from './signInWith'
import { isEntryColorId } from './entryColor'
import { t } from '../../i18n/translate.ts'

/** Tags as typed: a Japanese keyboard puts "、" or "，" where others put a comma. */
export function splitTags(text: string): string[] {
  return text.split(/[,、，]/).map((tag) => tag.trim()).filter(Boolean)
}

/** The item without the marks a mere use leaves, in one key order. */
function editedContent(entry: VaultEntry): string {
  return JSON.stringify({ ...entry, lastUsedAt: undefined, updatedAt: undefined }, (_key, value: unknown) =>
    typeof value === 'object' && value !== null && !Array.isArray(value)
      ? Object.fromEntries(Object.entries(value).sort(([left], [right]) => left < right ? -1 : 1)) : value)
}

/** Whether the item was changed (by a synchronization, for example) since its form was filled from `opened`. */
export function changedWhileEditing(opened: VaultEntry | undefined, now: VaultEntry): boolean {
  return opened !== undefined && editedContent(opened) !== editedContent(now)
}

export function planEntrySave(entries: VaultEntry[], draft: EntryDraft, originalSpace: VaultEntry['space'], canChangeRelated = true):
  | { status: 'ready'; saved: VaultEntry; entries: VaultEntry[] }
  | { status: 'missing' | 'conflict' | 'folder-not-empty' } {
  const previous = draft.id ? entries.find(entry => entry.space === originalSpace && entry.id === draft.id) : undefined
  if (draft.id && !previous) return { status: 'missing' }
  if (previous && originalSpace !== draft.space && entries.some(entry => entry.space === draft.space && entry.id === previous.id)) {
    return { status: 'conflict' }
  }
  // Only the folder itself would move: its items would stay behind with no folder to be found in.
  if (previous?.kind === 'group' && originalSpace !== draft.space &&
      entries.some(entry => entry.space === originalSpace && entry.parentId === previous.id)) {
    return { status: 'folder-not-empty' }
  }
  const relatedIds = validatedRelatedIds(entries, previous, draft.relatedIds, draft.space, canChangeRelated)
  const signInWith = validatedSignInWith(entries, previous, draft.signInWith, draft.space)
  const saved = draftToEntry({ ...draft, relatedIds, signInWith }, previous)
  return { status: 'ready', saved, entries: previous ? entries.map(entry => entry === previous ? saved : entry) : [...entries, saved] }
}

/** Folders are never marked; a draft that does not name the mark keeps the saved one. */
function entryRepromptFromDraft(draft: EntryDraft, previous: VaultEntry | undefined): { reprompt?: true } {
  if (draft.kind === 'group') return {}
  return (draft.reprompt ?? previous?.reprompt) === true ? { reprompt: true } : {}
}

/** Folders carry no color (KeePass groups have none); an unknown id in the draft keeps the saved color. */
function entryColorFromDraft(draft: EntryDraft, previous: VaultEntry | undefined): { color?: string } {
  if (draft.kind === 'group') return {}
  const color = draft.color === undefined || (draft.color !== '' && !isEntryColorId(draft.color)) ? previous?.color : draft.color
  return color ? { color } : {}
}

export function draftToEntry(draft: EntryDraft, previous?: VaultEntry): VaultEntry {
  if (previous?.siteRotation) throw new Error(t('サイトの変更を確認してから項目を編集してください。'))
  const field = (purpose: 'username' | 'password' | 'otp-secret', label: string, value: string) => ({
    id: previous?.fields.find((item) => item.purpose === purpose)?.id ?? crypto.randomUUID(),
    label, purpose, value, sensitive: purpose !== 'username', autofill: true,
  })
  const login = draft.kind === 'login'
  const signInWith = login ? draft.signInWith : undefined
  const browserFill = Object.prototype.hasOwnProperty.call(draft, 'browserFill') ? draft.browserFill : previous?.browserFill
  const itemKind = isItemKind(draft.kind) ? draft.kind : null
  const totp = draft.totp ?? (previous ? previous.fields.find((item) => item.purpose === 'otp-secret')?.value ?? '' : '')
  const otpLabel = otpTypeFromField(totp) === 'hotp' ? /* i18n-data */ 'ワンタイムコード (HOTP)' : /* i18n-data */ 'ワンタイムコード (TOTP)'
  const previousAdditionalFields = previous?.fields.filter((item) =>
    item.purpose !== 'username' && item.purpose !== 'password' && item.purpose !== 'otp-secret') ?? []
  const additionalFields: CredentialField[] = (draft.additionalFields ?? previousAdditionalFields).map((item) => ({ ...item }))
  const idpOrigins = draft.idpOrigins ?? previous?.idpOrigins
  const remainingAutoTypeRules = login ? previous?.autoTypeRules?.slice(1).map((rule) => ({ ...rule })) ?? [] : []
  const autoTypeRules = login ? [...(draft.autoTypeRule ? [{ ...draft.autoTypeRule }] : []), ...remainingAutoTypeRules] : []
  const includeAutoTypeRules = draft.autoTypeRule !== undefined || previous?.autoTypeRules !== undefined
  // The update deadline counts from the day the password value changed, not from any other edit.
  const previousPassword = previous?.fields.find((item) => item.purpose === 'password')?.value ?? ''
  const passwordChangedAt = !login || signInWith || !draft.password ? undefined
    : draft.password !== previousPassword || !previous ? new Date().toISOString() : previous.passwordChangedAt
  const now = new Date().toISOString()
  return {
    ...(!login && previous?.categoryKey && previous.space === draft.space ? { categoryKey: previous.categoryKey } : {}),
    ...(login && previous?.referenceCategoryId && previous.space === draft.space
      ? { referenceCategoryId: previous.referenceCategoryId } : {}),
    id: previous?.id ?? draft.id ?? crypto.randomUUID(), parentId: draft.parentId, kind: draft.kind, title: draft.title,
    ...((draft.templateId ?? previous?.templateId) ? { templateId: draft.templateId ?? previous?.templateId } : {}),
    ...(previous?.archived === undefined ? {} : { archived: previous.archived }),
    ...(previous?.auditIgnore ? { auditIgnore: { kinds: [...previous.auditIgnore.kinds], at: previous.auditIgnore.at } } : {}),
    ...(draft.kind === 'group' && (draft.travelSafe ?? previous?.travelSafe) === true ? { travelSafe: true } : {}),
    // The fill-only mark belongs to the shared space; moving the item to personal drops it.
    ...(draft.kind !== 'group' && draft.space === 'shared' && (draft.fillOnly ?? previous?.fillOnly) === true ? { fillOnly: true } : {}),
    ...(previous?.icon ? { icon: previous.icon } : {}),
    ...entryColorFromDraft(draft, previous),
    ...entryRepromptFromDraft(draft, previous),
    // The picked image is set and removed on its own in the dialog: carry it over like files.
    ...(draft.kind !== 'group' && previous?.customIcon ? { customIcon: previous.customIcon } : {}),
    relatedIds: [...(draft.relatedIds ?? previous?.relatedIds ?? [])],
    ...(signInWith ? { signInWith: { ...signInWith } } : {}),
    ...(login && browserFill ? { browserFill: { mode: browserFill.mode } } : {}),
    // Files are added and removed in the detail pane, never through the edit dialog: carry them over.
    ...(draft.kind !== 'group' && (draft.attachments ?? previous?.attachments)?.length
      ? { attachments: (draft.attachments ?? previous!.attachments!).map((item) => ({ ...item })) } : {}),
    ...(passwordChangedAt ? { passwordChangedAt } : {}),
    ...(login && previous?.passwordMaxAgeDays !== undefined ? { passwordMaxAgeDays: previous.passwordMaxAgeDays } : {}),
    ...(draft.expiresAt ? { expiresAt: draft.expiresAt } : {}),
    ...copyEntrySearchTerms(draft, previous),
    url: login ? draft.url : '',
    ...(draft.urlRules ? { urlRules: login ? draft.urlRules.map((rule) => ({ ...rule })) : [] } :
      previous?.urlRules ? { urlRules: login ? previous.urlRules.map((rule) => ({ ...rule })) : [] } : {}),
    ...(login && idpOrigins ? { idpOrigins: [...idpOrigins] } : {}),
    fields: login ? [field('username', /* i18n-data */ 'ログインID', draft.username), ...(signInWith ? [] : [field('password', /* i18n-data */ 'パスワード', draft.password)]),
      ...(totp ? [field('otp-secret', otpLabel, totp)] : []), ...additionalFields]
      : itemKind ? [...itemFieldsFor(itemKind, draft.itemValues ?? itemValuesFromEntry(previous), previous?.fields ?? []),
        // Fields the kind does not own (an imported address, say) stay, but never go to sites.
        ...additionalFields.filter((extra) => !isItemPurpose(extra.purpose))
          .map((extra) => ({ ...extra, autofill: extra.templateFieldId ? extra.autofill : false }))] : [],
    ...(includeAutoTypeRules ? { autoTypeRules } : {}),
    description: draft.description, environment: draft.environment, ownerLabel: draft.ownerLabel,
    tags: splitTags(draft.tags), favorite: draft.favorite,
    createdAt: previous?.createdAt ?? now, updatedAt: now, space: draft.space,
  }
}
