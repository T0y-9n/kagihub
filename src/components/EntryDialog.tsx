import { failureText } from '../i18n/failureText'
import { Banknote, Briefcase, Building2, CloudCog, Contact, CreditCard, FolderPlus, HeartPulse, IdCard, KeyRound, Landmark, Link2, Monitor, Plus, QrCode, Server, StickyNote, Terminal, Trash2, UserRound, WandSparkles, X } from 'lucide-react'
import { PasswordInput, SecretTextarea } from './password_input'
import { FILL_ONLY_NOTICE } from '../features/vault/fillOnly'
import { t } from '../i18n'
import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { AUTO_TYPE_LIMITS, normalizeIdpOrigins } from '../core/autoType'
import { DEFAULT_TOTP_SETTINGS, normalizeTotpInput, otpTypeFromField, totpConfigFromField, totpSettingsFromInput, type TotpAlgorithm, type TotpEncoder, type TotpSettings } from '../core/totp'
import { assessPassword } from '../features/security/passwordSecurity'
import { prepareEntryAutoType } from '../features/vault/entryAutoType'
import { createFieldReference, resolveFieldReference, type FieldReferenceOptions } from '../features/vault/fieldReferences'
import { expiryPresetDate, type ExpiryPreset } from '../features/vault/entryExpiry'
import { isOwnerFolder, suggestedEntryFolderIds } from '../features/vault/categories'
import { parsePlacementLabel, placementLabelFor } from '../features/vault/serverInstallDest'
import { SIGN_IN_PROVIDERS } from '../features/vault/signInWith'
import { isItemKind, itemValuesFromEntry, kindLabel, type ItemKind } from '../features/vault/itemKinds'
import { activeItemTemplates, templateFieldsFor, templateInputFromEntry, type ItemTemplateIcon, type ItemTemplateInput, type ItemTemplateRecord } from '../features/vault/itemTemplates'
import type { CredentialField, EntryDraft, EntryKind, Environment, ItemFieldPurpose, SignInProvider, SpaceKind, VaultEntry, ViewMode } from '../features/vault/types'
import { displayPath, entryField, getEntryPath } from '../features/vault/types'
import { ADDITIONAL_FIELD_GROUPS, createCredentialField, type AdditionalFieldPreset } from './additionalFieldCatalog'
import { splitTags } from '../features/vault/entryDraft'
import { additionalFieldsFromEntry, canAddFieldWithName, hasPlacementNameCollision, isPlacementField, isValidPlacementField,
  placementLinksFromEntry, removeSourceAndPlacementFields,
  renameSourceAndPlacementLabels } from './placementFieldLinks'
import { ItemFieldsEditor } from './ItemFieldsEditor'
import { PasswordGenerator, type PasswordGeneratorHistoryHandlers } from './PasswordGenerator'
import { UsernameGenerator, type EmailAliasBaseHandlers } from './UsernameGenerator'
import { QrScanner } from './QrScanner'
import { RelatedItemsEditor } from './RelatedItemsEditor'
import { TotpPreview } from './TotpPreview'
import { AttachmentsSection, type AttachmentHandlers } from './AttachmentsSection'
import { CustomIconSection, type CustomIconHandlers } from './CustomIconSection'
import { escapeClosesThisDialog } from './dialogFocus'
import { ItemTemplateManager } from './ItemTemplateManager'
import { ENTRY_COLORS } from '../features/vault/entryColor'

export function totpMessage(error: unknown): string {
  const message = failureText(error, '')
  return message ? t('TOTPを取り込めません: {message}', { message }) : t('TOTPを取り込めません。')
}

const PRIMARY_PASSWORD_SOURCE_ID = '__primary_password__'
const PRIMARY_USERNAME_SOURCE_ID = '__primary_username__'

function primaryPasswordSource(value: string, id = PRIMARY_PASSWORD_SOURCE_ID): CredentialField {
  return { id, label: /* i18n-data */ 'パスワード', purpose: 'password', value, sensitive: true, autofill: true }
}

function primaryUsernameSource(value: string, id = PRIMARY_USERNAME_SOURCE_ID): CredentialField {
  return { id, label: /* i18n-data */ 'ログインID', purpose: 'username', value, sensitive: false, autofill: true }
}

interface Props {
  entry?: VaultEntry
  parentId: string | null
  allEntries: VaultEntry[]
  currentSpace: SpaceKind
  mode: ViewMode
  onSave: (draft: EntryDraft) => void
  onClose: () => void
  generatedPasswordHistory?: Omit<PasswordGeneratorHistoryHandlers, 'remember'> & {
    remember: (value: string, context: { entryTitle?: string; entryUrl?: string }) => Promise<void>
  }
  /** The last base address for email aliases, kept in the encrypted personal space. */
  emailAliasBase?: EmailAliasBaseHandlers
  /** Attach and remove files on a saved item right here (the same section as the detail pane). */
  attachments?: AttachmentHandlers
  /** Set and remove the item's own image on a saved item; absent when the person may not write the space. */
  customIcon?: CustomIconHandlers
  /** Existing shared-space write permission (personal links are always editable). */
  canEditRelated?: boolean
  /** Owner and managers: may mark a shared item as fill only (members who cannot write never see its values). */
  canMarkFillOnly?: boolean
  itemTemplates?: Partial<Record<SpaceKind, ItemTemplateRecord[]>>
  onChangeItemTemplates?: (space: SpaceKind, records: ItemTemplateRecord[]) => Promise<void>
  canUseReference?: FieldReferenceOptions['canUse']
  /** Each space's default user name (KeePass Database Settings), put into a new item's empty user name. */
  defaultUserNames?: Partial<Record<SpaceKind, string>>
}

const ITEM_KIND_BUTTONS: ReadonlyArray<readonly [ItemKind, typeof KeyRound]> = [
  ['note', StickyNote], ['card', CreditCard], ['identity', IdCard], ['license', Monitor],
  ['bank', Banknote], ['wifi', CloudCog], ['server', Terminal], ['env', Terminal], ['ssh-key', KeyRound], ['client-certificate', IdCard], ['passkey', KeyRound],
]

const ITEM_TEMPLATE_ICONS: Record<ItemTemplateIcon, typeof KeyRound> = {
  building: Building2, key: KeyRound, note: StickyNote, briefcase: Briefcase,
  heart: HeartPulse, landmark: Landmark, contact: Contact, server: Server,
}

export function EntryDialog({ entry, parentId, allEntries, currentSpace, mode, onSave, onClose: closeEditor, generatedPasswordHistory, emailAliasBase, attachments, customIcon,
  canEditRelated = true, itemTemplates = {}, onChangeItemTemplates, canUseReference, defaultUserNames = {}, canMarkFillOnly = false }: Props) {
  const closeRef = useRef(closeEditor)
  const pickerOpen = useRef(false)
  const formRef = useRef<HTMLFormElement>(null)
  const fillOnlyHelpId = useId()
  const discardRef = useRef<HTMLDialogElement>(null)
  const returnFocus = useRef<HTMLElement | null>(typeof document !== 'undefined' && document.activeElement instanceof HTMLElement ? document.activeElement : null)
  useEffect(() => {
    const focusTarget = returnFocus.current
    // Escape in the generator history or profile dialogs on top must not close this form and drop typed changes.
    const closeOnEscape = (event: KeyboardEvent) => {
      const open = [...document.querySelectorAll('[role="dialog"][aria-modal="true"]')]
      if (discardRef.current?.open || !escapeClosesThisDialog(event, formRef.current, open)) return
      event.preventDefault()
      if (pickerOpen.current) { setReferencePurpose(null); return }
      closeRef.current()
    }
    window.addEventListener('keydown', closeOnEscape)
    return () => { window.removeEventListener('keydown', closeOnEscape); focusTarget?.focus() }
  }, [])
  const [kind, setKind] = useState<EntryKind>(entry?.kind ?? 'login')
  const [templateId, setTemplateId] = useState(entry?.templateId)
  const [itemValues, setItemValues] = useState<Partial<Record<ItemFieldPurpose, string>>>(() => itemValuesFromEntry(entry))
  const itemKind = isItemKind(kind) ? kind : null
  const lockedItem = Boolean(entry && isItemKind(entry.kind))
  const [title, setTitle] = useState(entry?.title ?? '')
  const [url, setUrl] = useState(entry?.url ?? '')
  const [username, setUsername] = useState(entry ? entryField(entry, 'username') : (defaultUserNames[currentSpace] ?? ''))
  const [password, setPassword] = useState(entry ? entryField(entry, 'password') : '')
  const [signInProvider, setSignInProvider] = useState<SignInProvider | 'password'>(entry?.signInWith?.provider ?? 'password')
  const [signInAccountEntryId, setSignInAccountEntryId] = useState(entry?.signInWith?.accountEntryId ?? '')
  const [signInAccountLabel, setSignInAccountLabel] = useState(entry?.signInWith?.accountLabel ?? '')
  const [space, setSpace] = useState(entry?.space ?? currentSpace)
  // A new item follows the chosen space's default user name while the field still holds the previous
  // space's default (or is empty); anything the person typed stays. Existing items are never changed.
  const switchDefaultUserName = (next: SpaceKind) => {
    if (entry || next === space) return
    if (username === '' || username === (defaultUserNames[space] ?? '')) setUsername(defaultUserNames[next] ?? '')
  }
  const [targetParent, setTargetParent] = useState(entry ? entry.parentId : parentId)
  const [description, setDescription] = useState(entry?.description ?? '')
  const [environment, setEnvironment] = useState<Environment>(entry?.environment ?? 'other')
  const [ownerLabel, setOwnerLabel] = useState(entry?.ownerLabel ?? '')
  const [tags, setTags] = useState(entry?.tags.join(', ') ?? '')
  const storedTotp = entry ? entryField(entry, 'otp-secret') : ''
  const [totpInput, setTotpInput] = useState(storedTotp)
  const [totpEncoder, setTotpEncoder] = useState<TotpEncoder>(() => {
    try { return totpConfigFromField(storedTotp)?.encoder === 'steam' ? 'steam' : 'numeric' } catch { return 'numeric' }
  })
  // Hand-set digits/algorithm and the period as typed text (validated by normalizeTotpInput, so a half-typed value shows the error).
  const [totpDigits, setTotpDigits] = useState<TotpSettings['digits']>(() => totpSettingsFromInput(storedTotp)?.digits ?? DEFAULT_TOTP_SETTINGS.digits)
  const [totpPeriod, setTotpPeriod] = useState(() => String(totpSettingsFromInput(storedTotp)?.period ?? DEFAULT_TOTP_SETTINGS.period))
  const [totpAlgorithm, setTotpAlgorithm] = useState<TotpAlgorithm>(() => totpSettingsFromInput(storedTotp)?.algorithm ?? DEFAULT_TOTP_SETTINGS.algorithm)
  const [additionalFields, setAdditionalFields] = useState<CredentialField[]>(() => additionalFieldsFromEntry(entry))
  const [placementLinks, setPlacementLinks] = useState<Record<string, string>>(() => placementLinksFromEntry(entry))
  const [fieldNameErrors, setFieldNameErrors] = useState<Record<string, string>>({})
  const [fieldCatalogError, setFieldCatalogError] = useState('')
  const [fieldMenuOpen, setFieldMenuOpen] = useState(false)
  const [placementMenuOpen, setPlacementMenuOpen] = useState(false)
  const [totpScannerOpen, setTotpScannerOpen] = useState(false)
  const [idpOriginsText, setIdpOriginsText] = useState(entry?.idpOrigins?.join('\n') ?? '')
  const [browserFillMode, setBrowserFillMode] = useState(entry?.browserFill?.mode ?? 'normal')
  let totp = ''
  let totpError = ''
  const totpSettings: TotpSettings = { digits: totpDigits, period: Number(totpPeriod.trim() || Number.NaN), algorithm: totpAlgorithm }
  try { totp = normalizeTotpInput(totpInput, { issuer: title.trim(), account: username.trim(), encoder: totpEncoder, settings: totpSettings }) } catch (error) { totpError = totpMessage(error) }
  const otpType = otpTypeFromField(totp)
  // The numeric/Steam choice only shapes TOTP; an HOTP URI keeps its own digits and counter.
  const showTotpEncoder = otpType !== 'hotp' && otpTypeFromField(totpInput) !== 'hotp'
  const changeTotpInput = (value: string) => {
    setTotpInput(value)
    if (otpTypeFromField(value) === 'totp') {
      try { setTotpEncoder(totpConfigFromField(value)?.encoder === 'steam' ? 'steam' : 'numeric') } catch { /* Keep the selected shape while the URI is incomplete. */ }
      // A pasted numeric URI brings its own digits/period/algorithm into the details; a bare secret keeps the choices.
      const pasted = totpSettingsFromInput(value)
      if (pasted) { setTotpDigits(pasted.digits); setTotpPeriod(String(pasted.period)); setTotpAlgorithm(pasted.algorithm) }
    }
  }
  let idpOrigins: string[] = []
  let idpOriginsError = ''
  try { idpOrigins = normalizeIdpOrigins(idpOriginsText.split('\n').map((line) => line.trim()).filter(Boolean)) }
  catch { idpOriginsError = t('IdP originは https://accounts.google.com のような、パスやクエリを含まないHTTPS originを1行に1つ書いてください。') }
  const [favorite, setFavorite] = useState(entry?.favorite ?? false)
  const [travelSafe, setTravelSafe] = useState(entry?.travelSafe === true)
  const [fillOnly, setFillOnly] = useState(entry?.fillOnly === true)
  const [expiresAt, setExpiresAt] = useState(entry?.expiresAt ?? '')
  const [color, setColor] = useState(entry?.color ?? '')
  const [reprompt, setReprompt] = useState(entry?.reprompt === true)
  const [relatedIds, setRelatedIds] = useState<string[]>(() => [...(entry?.relatedIds ?? [])])
  const existingAutoTypeRule = entry?.autoTypeRules?.[0]
  const [autoTypeSequence, setAutoTypeSequence] = useState(existingAutoTypeRule?.sequence ?? '')
  const [autoTypeWindowTitle, setAutoTypeWindowTitle] = useState(existingAutoTypeRule?.windowTitle ?? '')
  const [newAutoTypeRuleId] = useState(() => crypto.randomUUID())
  const [newAutoTypeUrlRuleId] = useState(() => crypto.randomUUID())
  const [multilineFieldIds, setMultilineFieldIds] = useState<Set<string>>(() => new Set(entry?.fields
    .filter((field) => field.label === /* i18n-data */ '証明書（PEM）' || field.value.includes('\n')).map((field) => field.id) ?? []))
  const [generatorOpen, setGeneratorOpen] = useState(false)
  const [usernameGeneratorOpen, setUsernameGeneratorOpen] = useState(false)
  const [templateManagerOpen, setTemplateManagerOpen] = useState(false)
  const [templateManagerInitial, setTemplateManagerInitial] = useState<ItemTemplateInput>()
  const availableTemplates = activeItemTemplates(itemTemplates[space] ?? [])
  const applyTemplate = (template: ItemTemplateRecord) => {
    setKind(template.baseKind)
    setTemplateId(template.id)
    setAdditionalFields(templateFieldsFor(template))
    setItemValues({})
  }
  const chooseKind = (next: EntryKind) => {
    setKind(next)
    setTemplateId(undefined)
    if (!entry) setAdditionalFields([])
  }
  const [referencePurpose, setReferencePurpose] = useState<'username' | 'password' | null>(null)
  pickerOpen.current = referencePurpose !== null
  let assessedPassword = password
  try { assessedPassword = resolveFieldReference(password, allEntries, { source: entry, canUse: canUseReference }) } catch { assessedPassword = '' }
  const passwordAssessment = assessPassword(assessedPassword)
  const ownerFolder = entry && isOwnerFolder(entry)
  const categoryFolder = Boolean(entry?.kind === 'group' && getEntryPath(allEntries, entry.id).some(ancestor => ancestor.categoryKey))
  const spaceEntries = allEntries.filter(candidate => candidate.space === space)
  const referenceCandidates = referencePurpose === null ? [] : spaceEntries.filter((candidate) =>
    candidate.id !== entry?.id && candidate.kind !== 'group' && !candidate.archived && (!canUseReference || canUseReference(candidate)) &&
    candidate.fields.some((field) => field.purpose === referencePurpose && field.value !== ''))
  const candidates = spaceEntries.filter((candidate) => candidate.id !== entry?.id && candidate.kind === 'group'
    && (!entry || entry.kind !== 'group' || !getEntryPath(allEntries, candidate.id).some(ancestor => ancestor.id === entry.id)))
  const suggestedIds = useMemo(() => kind === 'login'
    ? suggestedEntryFolderIds(allEntries, space, title, url, splitTags(tags), entry?.id)
    : new Set<string>(), [allEntries, space, kind, title, url, tags, entry?.id])
  const folderOption = (folder: VaultEntry) => <option value={folder.id} key={folder.id}>{displayPath(spaceEntries, folder.id)}</option>
  const primaryUsername = entry?.fields.find((field) => field.purpose === 'username')
  const primaryPassword = entry?.fields.find((field) => field.purpose === 'password')
  const primaryOtp = entry?.fields.find((field) => field.purpose === 'otp-secret')
  const passwordSource = primaryPasswordSource(password, primaryPassword?.id)
  const usesPassword = signInProvider === 'password'
  const placementSources = [...(usesPassword ? [passwordSource] : []), ...additionalFields.filter((field) => field.sensitive && field.purpose !== 'otp-secret')]
  const allSourceFields = [primaryUsernameSource(username, primaryUsername?.id), ...(usesPassword ? [passwordSource] : []),
    ...(totp ? [{ id: primaryOtp?.id ?? '__primary_otp_secret__', label: /* i18n-data */ `ワンタイムコード (${otpType === 'hotp' ? 'HOTP' : 'TOTP'})`, purpose: 'otp-secret' as const,
      value: totp, sensitive: true, autofill: true }] : []),
    ...additionalFields.filter((field) => !isPlacementField(field))]
  const sourceLabelCounts = new Map<string, number>()
  for (const field of allSourceFields) {
    const label = field.label.normalize('NFKC')
    sourceLabelCounts.set(label, (sourceLabelCounts.get(label) ?? 0) + 1)
  }
  const selectablePlacementSources = placementSources.filter((field) => {
    const label = field.label.normalize('NFKC')
    return label.length > 0 && label.trim() === label && sourceLabelCounts.get(label) === 1
  })
  const addField = (preset: AdditionalFieldPreset, allowedSourceId?: string) => {
    if (!canAddFieldWithName(additionalFields, allSourceFields, preset.label, placementLinks, allowedSourceId)) {
      setFieldCatalogError(t('この名前の配置先がすでにあります。既存の登録を残すため、同じ名前の欄は追加できません。'))
      return undefined
    }
    const id = crypto.randomUUID()
    const added = createCredentialField(preset, id)
    setAdditionalFields((current) => [...current, added])
    if (preset.multiline) setMultilineFieldIds((current) => new Set(current).add(id))
    setFieldCatalogError('')
    setFieldMenuOpen(false)
    setPlacementMenuOpen(false)
    return id
  }
  const addPlacementField = (source: CredentialField) => {
    const id = addField({ label: placementLabelFor(source.label), purpose: 'text', sensitive: false, autofill: false }, source.id)
    if (id === undefined) return
    setPlacementLinks((current) => ({ ...current, [id]: source.id }))
  }
  const updateField = (id: string, patch: Partial<Pick<CredentialField, 'label' | 'value' | 'autofill'>>) => {
    const source = additionalFields.find((field) => field.id === id)
    if (patch.label !== undefined && source && !isPlacementField(source)) {
      if (hasPlacementNameCollision(additionalFields, allSourceFields, id, patch.label)) {
        setFieldNameErrors((current) => ({ ...current, [id]: t('その名前の配置先がすでにあります。別の名前を使ってください。') }))
        return
      }
      setFieldNameErrors((current) => {
        const next = { ...current }
        delete next[id]
        return next
      })
      setAdditionalFields((current) => renameSourceAndPlacementLabels(current, placementLinks, id, patch.label!, allSourceFields)
        .map((field) => field.id === id ? { ...field, ...patch } : field))
      return
    }
    if (patch.label !== undefined && source && isPlacementField(source)) {
      const sourceLabel = parsePlacementLabel(patch.label)
      const matches = sourceLabel === null ? [] : allSourceFields.filter((field) =>
        field.label.normalize('NFKC') === sourceLabel.normalize('NFKC'))
      setPlacementLinks((current) => {
        const next = { ...current }
        delete next[id]
        if (matches.length === 1) next[id] = matches[0]!.id
        return next
      })
    }
    setAdditionalFields((current) => current.map((field) => field.id === id ? { ...field, ...patch } : field))
  }
  const removeField = (id: string) => {
    const source = additionalFields.find((field) => field.id === id)
    if (source && !isPlacementField(source)) {
      setAdditionalFields((current) => removeSourceAndPlacementFields(current, placementLinks, id))
      setPlacementLinks((current) => Object.fromEntries(Object.entries(current).filter(([fieldId, sourceId]) => fieldId !== id && sourceId !== id)))
      return
    }
    setAdditionalFields((current) => current.filter((field) => field.id !== id))
    setPlacementLinks((current) => {
      const next = { ...current }
      delete next[id]
      return next
    })
  }
  // Compare the raw inputs so an unfinished URL or OTP still counts as an edit.
  const draftInputs = {
    kind, templateId, itemValues, title, url, username, password, signInProvider, signInAccountEntryId,
    signInAccountLabel, space, targetParent, description, environment, ownerLabel, tags, totpInput,
    totpEncoder, totpDigits, totpPeriod, totpAlgorithm, additionalFields, idpOriginsText, browserFillMode,
    favorite, travelSafe, fillOnly, expiresAt, color, reprompt, relatedIds, autoTypeSequence, autoTypeWindowTitle,
  }
  const [initialDraftInputs] = useState(draftInputs)
  const onClose = () => {
    if (JSON.stringify(draftInputs) === JSON.stringify(initialDraftInputs)) {
      closeEditor()
      return
    }
    const discard = discardRef.current
    if (!discard || discard.open) return
    discard.showModal()
    discard.querySelector('button')?.focus()
  }
  closeRef.current = onClose

  const preparedAutoType = prepareEntryAutoType({
    sequence: autoTypeSequence, url, windowTitle: autoTypeWindowTitle, username, password, totp, idpOrigins, additionalFields, existingRule: existingAutoTypeRule,
    existingUrlRules: entry?.urlRules, newRuleId: newAutoTypeRuleId, newUrlRuleId: newAutoTypeUrlRuleId,
  })
  const submit = (event: React.FormEvent) => {
    event.preventDefault()
    const hasInvalidPlacement = additionalFields.some((field) => isPlacementField(field) && !isValidPlacementField(field, allSourceFields))
    if (kind === 'login' && hasInvalidPlacement) {
      const invalid = formRef.current?.querySelector<HTMLElement>('[data-invalid-destination="true"]')
      invalid?.closest('details')?.setAttribute('open', '')
      invalid?.focus()
      return
    }
    if (kind === 'login' && (preparedAutoType.error || totpError || idpOriginsError)) return
    const signInWith = kind === 'login' && !usesPassword ? {
      provider: signInProvider,
      ...(signInAccountEntryId ? { accountEntryId: signInAccountEntryId } : {}),
      ...(signInAccountLabel.trim() ? { accountLabel: signInAccountLabel.trim() } : {}),
    } : undefined
    const browserFill = kind === 'login' && browserFillMode !== 'normal' ? { mode: browserFillMode } : undefined
    onSave({ id: entry?.id, kind, templateId, title: title.trim(), url: url.trim(), username, password: usesPassword ? password : '', signInWith, browserFill, space, parentId: targetParent,
      totp: kind === 'login' ? totp : '', idpOrigins: kind === 'login' ? idpOrigins : [],
      ...(kind === 'group' ? { travelSafe } : {}),
      // Only those who may write the shared space change the mark; for others the saved mark is kept as it is.
      ...(canMarkFillOnly && kind !== 'group' ? { fillOnly } : {}),
      // An item keeps its other fields (an import's address or e-mail) as they are.
      additionalFields: kind === 'login' || itemKind ? additionalFields : [],
      ...(itemKind ? { itemValues } : {}),
      description, environment, ownerLabel, tags, favorite,
      expiresAt,
      ...(kind !== 'group' ? { color, reprompt } : {}),
      relatedIds,
      autoTypeRule: kind === 'login' ? preparedAutoType.rule : undefined,
      urlRules: kind === 'login' ? preparedAutoType.urlRules : [],
    })
  }
  if (templateManagerOpen) return <ItemTemplateManager space={space} records={itemTemplates[space] ?? []} initial={templateManagerInitial}
    {...(onChangeItemTemplates ? { onChange: (records: ItemTemplateRecord[]) => onChangeItemTemplates(space, records) } : {})}
    onClose={() => setTemplateManagerOpen(false)} />
  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}>
    <form ref={formRef} className="modal entry-dialog" role="dialog" aria-modal="true" onSubmit={submit}
      onInvalidCapture={(event) => {
        const section = event.target instanceof HTMLElement ? event.target.closest('details.entry-editor-advanced') : null
        if (section instanceof HTMLDetailsElement) section.open = true
      }} aria-label={entry ? t('{value}を編集', { value: kindLabel(entry.kind) }) : t('新しく登録')}>
      <div className="modal-header"><div><span className="eyebrow">{entry ? t('内容を更新') : t('新しい項目')}</span><h2>{entry ? entry.title : t('新しく登録')}</h2></div><button type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
      <div className="entry-editor-body">
      {entry ? <p className="entry-editor-kind">{kindLabel(kind)}</p> : (
      <div className="kind-switch" role="group" aria-label={t('項目の種類')}>
        <button type="button" aria-pressed={kind === 'login'} className={kind === 'login' ? 'active' : ''} onClick={() => chooseKind('login')}><KeyRound size={18} />{t('ログイン情報')}</button>
        <button type="button" aria-pressed={kind === 'group'} className={kind === 'group' ? 'active' : ''} onClick={() => chooseKind('group')}><FolderPlus size={18} />{kindLabel('group')}</button>
        {ITEM_KIND_BUTTONS.map(([value, Icon]) => <button type="button" key={value}
          aria-pressed={kind === value} className={kind === value ? 'active' : ''} onClick={() => chooseKind(value)}><Icon size={18} />{kindLabel(value)}</button>)}
      </div>
      )}
      <div className="form-grid">
        <label className="span-2">{t('名前（必須）')}<input autoFocus required value={title} onChange={(event) => setTitle(event.target.value)} placeholder={t('例：ネット銀行')} /></label>
        {itemKind && <ItemFieldsEditor kind={itemKind} values={itemValues}
          onChange={(purpose, value) => setItemValues((previous) => ({ ...previous, [purpose]: value }))} />}
        {itemKind && templateId && <div className="span-2 template-value-fields">
          {additionalFields.filter(field => field.templateFieldId).map(field => <label key={field.id}>{t(field.label)}
            {field.templateFieldType === 'note'
              ? field.sensitive
                ? <SecretTextarea label={t(field.label)} rows={3} value={field.value} onChange={event => updateField(field.id, { value: event.target.value })} />
                : <textarea rows={3} value={field.value} onChange={event => updateField(field.id, { value: event.target.value })} />
              : <input type={field.sensitive || field.templateFieldType === 'secret' ? 'password' : field.templateFieldType ?? 'text'} value={field.value}
                onCopy={field.sensitive ? (event) => event.preventDefault() : undefined}
                onCut={field.sensitive ? (event) => event.preventDefault() : undefined}
                onDragStart={field.sensitive ? (event) => event.preventDefault() : undefined}
                autoComplete="off" onChange={event => updateField(field.id, { value: event.target.value })} />}
          </label>)}
        </div>}
        {kind === 'login' && <>
          <label className="span-2">{t('URL（Webサイト／Webメール）')}<input type="url" value={url} onChange={(event) => setUrl(event.target.value)} placeholder="https://mail.example.com" /></label>
          {mode !== 'advanced' && existingAutoTypeRule && preparedAutoType.error &&
            <p className="form-error span-2 auto-type-error" role="alert">{t('{error} 詳細モードでAuto-Typeを修正してください。', { error: preparedAutoType.error })}</p>}
          <label>{t('ログインID')}<div className="password-input-row"><input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="off" /><button type="button" className="generator-open" onClick={() => setReferencePurpose('username')} aria-label={t('ログインIDに別の項目の値を使う')} title={t('別の項目の値を使う')}><Link2 size={17} /></button><button type="button" className="generator-open" onClick={() => setUsernameGeneratorOpen(true)} aria-label={t('ログインIDを作る')} title={t('ユーザー名を作る')}><UserRound size={17} /></button></div></label>
          {usesPassword && <label>{t('パスワード')}<PasswordInput label={t('パスワード')} value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="new-password"><button type="button" className="generator-open" onClick={() => setReferencePurpose('password')} aria-label={t('パスワードに別の項目の値を使う')} title={t('別の項目の値を使う')}><Link2 size={17} /></button><button type="button" className="generator-open" onClick={() => setGeneratorOpen(true)} aria-label={t('強いパスワードを作る')}><WandSparkles size={17} /></button></PasswordInput><span className={`inline-strength ${passwordAssessment.strength}`}>{passwordAssessment.label}<span>{passwordAssessment.explanation}</span></span>{passwordAssessment.reason && <span className="strength-reason">{passwordAssessment.strength === 'weak' ? t('弱い理由') : t('理由')}: {passwordAssessment.reason}</span>}</label>}
          {referencePurpose && <section className="span-2 field-reference-picker" role="dialog" aria-label={t('{value}に使う項目を選ぶ', { value: referencePurpose === 'username' ? t('ログインID') : t('パスワード') })}>
            <div><strong>{t('別の項目の{value}を使う', { value: referencePurpose === 'username' ? t('ログインID') : t('パスワード') })}</strong><button type="button" className="icon-button" onClick={() => setReferencePurpose(null)} aria-label={t('参照先の選択を閉じる')}><X size={16} /></button></div>
            {referenceCandidates.length > 0 ? <ul>{referenceCandidates.map((candidate) => <li key={`${candidate.space}/${candidate.id}`}><button type="button" onClick={() => {
              const value = createFieldReference(referencePurpose === 'username' ? 'U' : 'P', candidate.id)
              if (referencePurpose === 'username') setUsername(value); else setPassword(value)
              setReferencePurpose(null)
            }}><strong>{candidate.title}</strong><small>{displayPath(spaceEntries, candidate.id)}</small></button></li>)}</ul>
              : <p>{t('使える項目がありません。')}</p>}
          </section>}
          {usernameGeneratorOpen && <div className="span-2"><UsernameGenerator currentUsername={username} emailBase={emailAliasBase}
            onUse={(value) => { setUsername(value); setUsernameGeneratorOpen(false) }} onClose={() => setUsernameGeneratorOpen(false)} /></div>}
          {generatorOpen && <div className="span-2"><PasswordGenerator currentPassword={password} url={url} history={generatedPasswordHistory && {
            ...generatedPasswordHistory,
            remember: (value) => generatedPasswordHistory.remember(value, { entryTitle: title, entryUrl: url }),
          }} onUse={(value) => { setPassword(value); setGeneratorOpen(false) }} onClose={() => setGeneratorOpen(false)} /></div>}
          <label className="span-2 totp-field">{t('ワンタイムコード ({value})（任意）', { value: otpType === 'hotp' ? 'HOTP' : 'TOTP' })}
            <div className="password-input-row">
              {showTotpEncoder && <select className="totp-encoder-select" aria-label={t('ワンタイムコードの形式')} value={totpEncoder}
                onChange={(event) => setTotpEncoder(event.target.value as TotpEncoder)}>
                <option value="numeric">{t('数字')}</option><option value="steam">Steam</option>
              </select>}
              <input value={totpInput} onChange={(event) => changeTotpInput(event.target.value)} autoComplete="off" spellCheck={false}
                autoCapitalize="none" autoCorrect="off" placeholder={t('otpauth://… または Base32の秘密鍵')}
                aria-invalid={totpError ? 'true' : undefined} aria-describedby={totpError ? 'totp-help totp-error' : 'totp-help'} />
              <button type="button" className="generator-open" onClick={() => setTotpScannerOpen(true)} aria-label={t('QRコードからワンタイムを取り込む')}><QrCode size={17} /></button>
            </div>
            {showTotpEncoder && totpEncoder === 'numeric' && <details className="totp-advanced"><summary>{t('詳しい設定')}</summary>
              <div className="totp-advanced-row">
                <select aria-label={t('ワンタイムコードの桁数')} value={totpDigits} onChange={(event) => setTotpDigits(Number(event.target.value) as TotpSettings['digits'])}>
                  <option value="6">{t('6桁')}</option><option value="7">{t('7桁')}</option><option value="8">{t('8桁')}</option>
                </select>
                <input type="number" inputMode="numeric" min={15} max={120} step={1} aria-label={t('ワンタイムコードの期間（秒）')} value={totpPeriod}
                  onChange={(event) => setTotpPeriod(event.target.value)} />
                <span>{t('秒')}</span>
                <select aria-label={t('ワンタイムコードのアルゴリズム')} value={totpAlgorithm} onChange={(event) => setTotpAlgorithm(event.target.value as TotpAlgorithm)}>
                  <option value="SHA1">SHA1</option><option value="SHA256">SHA256</option><option value="SHA512">SHA512</option>
                </select>
              </div>
              <small>{t('既定は6桁・30秒・SHA1。サイトに指定があるときだけ変えます。')}</small>
            </details>}
            <small id="totp-help">{t('認証アプリ登録用のQR（otpauth://）を読み取るか、秘密鍵を手入力します。秘密鍵は暗号化した金庫だけに保存し、AIや接続を仲介するアプリには渡しません。')}</small>
            {totpError && <span id="totp-error" className="form-error" role="alert">{totpError}</span>}
            {!totpError && totp && <TotpPreview uri={totp} />}
          </label>
          {totpScannerOpen && <QrScanner title={t('ワンタイムのQRを読み取る')} hint={t('認証アプリに登録するQRコード（otpauth://…）をカメラまたは画像から読み取ります。')}
            onResult={(text) => { normalizeTotpInput(text); changeTotpInput(text.trim()); setTotpScannerOpen(false) }} onClose={() => setTotpScannerOpen(false)} />}
        </>}
        <fieldset className="span-2 destination" disabled={categoryFolder}><legend>{t('保存先')}</legend><label><input type="radio" name="space" checked={space === 'personal'} onChange={() => { switchDefaultUserName('personal'); setSpace('personal'); setTargetParent(null); setRelatedIds([]); setSignInAccountEntryId('') }} />{t('個人の金庫')}</label><label><input type="radio" name="space" checked={space === 'shared'} onChange={() => { switchDefaultUserName('shared'); setSpace('shared'); setTargetParent(null); setRelatedIds([]); setSignInAccountEntryId('') }} />{t('共有の金庫')}</label></fieldset>
        <label className="span-2">{t('どのフォルダーに置きますか')}
          <select disabled={ownerFolder} value={targetParent ?? ''} onChange={(event) => setTargetParent(event.target.value || null)}>
            <option value="">{t('一番上')}</option>
            {suggestedIds.size > 0 && <optgroup label={t('保存先の候補')}>{candidates.filter(folder => suggestedIds.has(folder.id)).map(folderOption)}</optgroup>}
            {candidates.filter(folder => !suggestedIds.has(folder.id)).map(folderOption)}
          </select>
        </label>
      </div>
      <details className="entry-editor-advanced">
        <summary>{t('詳しい設定')}</summary>
        {entry && !lockedItem && !categoryFolder && <div className="form-grid"><label className="span-2">{t('項目の種類')}
          <select value={kind} onChange={(event) => chooseKind(event.target.value as EntryKind)}>
            <option value="login">{kindLabel('login')}</option>
            <option value="group">{kindLabel('group')}</option>
          </select>
        </label></div>}
      <section className="item-template-choices" aria-labelledby="item-template-choices-title">
        <div className="item-template-heading"><h3 id="item-template-choices-title">{t('自分の型')}</h3><div>
          {entry && entry.kind !== 'group' && <button type="button" className="secondary" onClick={() => {
            setTemplateManagerInitial(templateInputFromEntry(entry)); setTemplateManagerOpen(true)
          }}>{t('この項目から型を作る')}</button>}
          <button type="button" className="secondary" onClick={() => { setTemplateManagerInitial(undefined); setTemplateManagerOpen(true) }}>{t('型を作る・直す')}</button>
        </div></div>
        <div className="item-template-grid">
          {availableTemplates.map((template) => {
            const Icon = ITEM_TEMPLATE_ICONS[template.icon]
            return <button type="button" key={template.id} disabled={Boolean(entry)} aria-pressed={templateId === template.id}
              className={templateId === template.id ? 'active' : ''} onClick={() => applyTemplate(template)}><Icon size={18} />{template.name}</button>
          })}
          {availableTemplates.length === 0 && <p>{t('この保存先には型がありません。')}</p>}
        </div>
      </section>
        <div className="form-grid">
          {kind === 'login' && <>
          <label className="span-2">{t('ログインの方法')}
            <select value={signInProvider} onChange={(event) => {
              setSignInProvider(event.target.value as SignInProvider | 'password')
              if (event.target.value === 'password') { setSignInAccountEntryId(''); setSignInAccountLabel('') }
            }}>
              <option value="password">{t('パスワード')}</option>
              {SIGN_IN_PROVIDERS.map(([provider, label]) => <option key={provider} value={provider}>{t('{label} でログイン', { label: t(label) })}</option>)}
            </select>
          </label>
          {!usesPassword && <>
            <label>{t('どのアカウントで入りますか')}
              <select value={signInAccountEntryId} onChange={(event) => setSignInAccountEntryId(event.target.value)}>
                <option value="">{t('名前を書く')}</option>
                {spaceEntries.filter((candidate) => candidate.kind === 'login' && candidate.id !== entry?.id)
                  .map((candidate) => <option key={candidate.id} value={candidate.id}>{candidate.title}</option>)}
              </select>
            </label>
            {!signInAccountEntryId && <label>{t('アカウントの名前')}<input value={signInAccountLabel}
              onChange={(event) => setSignInAccountLabel(event.target.value)} placeholder={t('例：仕事用')} /></label>}
          </>}
          <div className="span-2 additional-fields">
            {additionalFields.map((field) => {
              const placementSource = parsePlacementLabel(field.label)
              const placementField = isPlacementField(field)
              const matchingSources = placementSource === null ? [] : allSourceFields.filter((source) =>
                source.label.normalize('NFKC') === placementSource.normalize('NFKC'))
              const invalidDestination = placementField && !isValidPlacementField(field, allSourceFields)
              const multiline = field.templateFieldType === 'note' || (!field.templateFieldType && (field.sensitive || multilineFieldIds.has(field.id) || field.label === /* i18n-data */ '証明書（PEM）' || field.value.includes('\n')))
              return <div className="additional-field-row" key={field.id}>
              <label>{t('項目名')}<input readOnly={field.label === /* i18n-data */ '証明書（PEM）' || placementField}
                aria-readonly={field.label === /* i18n-data */ '証明書（PEM）' || placementField || undefined}
                aria-invalid={fieldNameErrors[field.id] ? 'true' : undefined}
                value={t(field.label)} onChange={(event) => updateField(field.id, { label: event.target.value })} />
                {field.sensitive && (!field.label.trim() || field.label.normalize('NFKC').trim() !== field.label.normalize('NFKC') || sourceLabelCounts.get(field.label.normalize('NFKC')) !== 1) &&
                  <small>{t('前後の空白や同じ名前の項目があるため、配置先から選べません。名前を直してください。')}</small>}
                {field.label === /* i18n-data */ '証明書（PEM）' &&
                  <small>{t('複数行形式を保つため、証明書（PEM）の名前は変更できません。')}</small>}
                {placementField && <small>{t('配置先名は選んだ欄と結び付いています。変更するときは削除して「置き先」から追加し直してください。')}</small>}
                {fieldNameErrors[field.id] && <small role="alert">{fieldNameErrors[field.id]}</small>}
              </label>
              <label>{t('値')}{multiline
                ? field.sensitive
                  ? <SecretTextarea label={t('{label} の秘密', { label: t(field.label) })} rows={2} value={field.value}
                    onChange={(event) => updateField(field.id, { value: event.target.value })} />
                  : <textarea className="multiline-field" rows={2} value={field.value}
                    autoComplete="off" spellCheck={false} autoCapitalize="none" autoCorrect="off"
                    onChange={(event) => updateField(field.id, { value: event.target.value })} />
                : <input type={field.sensitive || field.templateFieldType === 'secret' ? 'password' : field.templateFieldType ?? 'text'} value={field.value} aria-invalid={invalidDestination ? 'true' : undefined} data-invalid-destination={invalidDestination ? 'true' : undefined}
                  aria-describedby={placementField ? `placement-help-${field.id}` : undefined}
                  inputMode={field.label.includes(/* i18n-data */ 'ポート') ? 'numeric' : undefined} autoComplete="off"
                  onCopy={field.sensitive ? (event) => event.preventDefault() : undefined}
                  onCut={field.sensitive ? (event) => event.preventDefault() : undefined}
                  onDragStart={field.sensitive ? (event) => event.preventDefault() : undefined}
                  onChange={(event) => updateField(field.id, { value: event.target.value })} />}
                {placementField && <>
                  <small id={`placement-help-${field.id}`}>{t('形式: 小文字の user@host:/絶対パス。空白、..、;、$ は使えません。')}</small>
                  {invalidDestination && <span className="form-error" role="alert">{placementSource === null
                    ? t('置き先が秘密項目に結び付いていません。秘密欄から選び直してください。')
                    : matchingSources.length !== 1
                      ? t('置き先の欄名が一意な項目に結び付いていません。')
                      : field.sensitive || field.purpose !== 'text'
                        ? t('配置先は秘密でないテキスト欄にしてください。')
                        : t('置き先の形式が違います。小文字のユーザー名と絶対パスで入力してください。')}</span>}
                </>}
              </label>
              <button type="button" className="remove-field" aria-label={t('{value}を削除', { value: t(field.label) || t('追加項目') })}
                onClick={() => removeField(field.id)}><Trash2 size={17} /></button>
              {/* The browser extension fills fields with this mark by their heading (PIN) or digit by digit (the 3rd digit
   of a confirmation number). */}
              {!placementField && field.purpose !== 'email' && <label className="field-autofill">
                <input type="checkbox" aria-label={t('{value}をサイトへ入力する', { value: t(field.label) || t('追加項目') })} checked={field.autofill}
                  onChange={(event) => updateField(field.id, { autofill: event.target.checked })} />
                <span>{t('サイトへ入力する（拡張機能が見出しや「3桁目」を見て入れます）')}</span>
              </label>}
            </div>})}
            <div className="add-field-control">
              <button type="button" className="add-field-button" aria-expanded={fieldMenuOpen} aria-controls="additional-field-menu"
                onClick={() => setFieldMenuOpen((open) => !open)}><Plus size={17} />{t('項目を追加')}</button>
              {fieldCatalogError && <small className="form-error" role="alert">{fieldCatalogError}</small>}
              <div id="additional-field-menu" className="add-field-menu" hidden={!fieldMenuOpen} aria-label={t('追加する項目')}>
                {ADDITIONAL_FIELD_GROUPS.map((group) => <section className="add-field-category" key={group.label} aria-label={t(group.label)}>
                  <h3>{t(group.label)}</h3>
                  {group.label === /* i18n-data */ 'ログイン・メール' && <p>{t('メールアドレスはログインIDかメールアドレス欄に、メールボックスのパスワードはパスワード欄に保存します。メールソフトへ渡す時にも、この 2 つを使います。')}</p>}
                  {group.label === /* i18n-data */ 'API・トークン' && <p>{t('API キーやトークンは、サービスごとに別のログイン項目を作り、パスワード欄に保存します。URL にはサービスの API のアドレスを入れます。')}</p>}
                  {group.placement
                    ? <>
                      <button type="button" aria-expanded={placementMenuOpen} aria-controls="placement-field-choices"
                        onClick={() => setPlacementMenuOpen((open) => !open)}>{t('配置先（サーバのファイル）')}</button>
                      <div id="placement-field-choices" className="placement-field-choices" role="group" aria-label={t('置き先に使う秘密項目')} hidden={!placementMenuOpen}>
                        <p>{t('秘密項目から選ぶ')}</p>
                        {selectablePlacementSources.map((field) => <button type="button" key={field.id}
                          onClick={() => addPlacementField(field)}>{t(field.label)}</button>)}
                  {selectablePlacementSources.length === 0 && <small role="status">{t('同じ名前の項目があるか、名前の前後に空白があります。項目名を直すと選べます。')}</small>}
                      </div>
                    </>
                    : <div>{group.fields.map((preset) => <button type="button" key={preset.label} onClick={() => addField(preset)}>{t(preset.label)}</button>)}</div>}
                </section>)}
              </div>
            </div>
          </div>
          </>}
        <label className="span-2">{t('メモ')}<textarea value={description} onChange={(event) => setDescription(event.target.value)} rows={2} /></label>
        <label className="span-2">{t('タグ（カンマ区切り）')}<input value={tags} onChange={(event) => setTags(event.target.value)} /></label>
        {canMarkFillOnly && kind !== 'group' && space === 'shared' && <div className="span-2 entry-fill-only">
          <label className="checkbox">
            <input type="checkbox" aria-describedby={fillOnlyHelpId} checked={fillOnly} onChange={(event) => setFillOnly(event.target.checked)} />
            <span>{t('入力だけ許す（書けない職員にはパスワードなどの値を見せず、拡張での入力だけ許します）')}</span>
          </label>
          <small id={fillOnlyHelpId}>{t('{FILL_ONLY_NOTICE}（端末では復号されます）', { FILL_ONLY_NOTICE: t(FILL_ONLY_NOTICE) })}</small>
        </div>}
        {kind === 'group' && <label className="checkbox span-2"><input type="checkbox" checked={travelSafe} onChange={(event) => setTravelSafe(event.target.checked)} />{t('旅行に持っていく（旅行モードの間もこのフォルダーの中身を出します）')}</label>}
        {kind !== 'group' && <div className="span-2 entry-expiry-editor">
          <label>{t('有効期限（任意）')}<input type="date" value={expiresAt} onChange={(event) => setExpiresAt(event.target.value)} /></label>
          <div className="entry-expiry-presets" role="group" aria-label={t('有効期限のよく使う選択')}>
            {([['30-days', t('30日後')], ['90-days', t('90日後')], ['one-year', t('1年後')]] as const).map(([preset, label]) =>
              <button type="button" key={preset} onClick={() => setExpiresAt(expiryPresetDate(new Date(), preset as ExpiryPreset))}>{label}</button>)}
            <button type="button" onClick={() => setExpiresAt('')}>{t('なし')}</button>
          </div>
        </div>}
        {kind !== 'group' && <fieldset className="span-2 entry-color-picker" aria-label={t('項目の色')}><legend>{t('色（任意。一覧の左端に細い帯で出ます）')}</legend>
          <label className="entry-color-swatch is-none" title={t('色なし')}><input type="radio" name="entry-color" value="" checked={color === ''}
            onChange={() => setColor('')} aria-label={t('色なし')} /><span aria-hidden="true">{t('なし')}</span></label>
          {ENTRY_COLORS.map((choice) => <label key={choice.id} className="entry-color-swatch" title={t(choice.label)}>
            <input type="radio" name="entry-color" value={choice.id} checked={color === choice.id} onChange={() => setColor(choice.id)} aria-label={t(choice.label)} />
            <span aria-hidden="true" style={{ background: choice.hex }} /></label>)}
        </fieldset>}
        {kind !== 'group' && <label className="checkbox span-2"><input type="checkbox" name="entry-reprompt" checked={reprompt}
          onChange={(event) => setReprompt(event.target.checked)} />{t('見る前に確かめる（値の表示・写し・入力の前に金庫パスフレーズか Windows Hello を求めます）')}</label>}
        <RelatedItemsEditor entryId={entry?.id} space={space} allEntries={allEntries} value={relatedIds}
          canEdit={space === 'personal' || canEditRelated} onChange={setRelatedIds} />
        {mode === 'advanced' && <>
          <label>{t('環境')}<select value={environment} onChange={(event) => setEnvironment(event.target.value as Environment)}><option value="local">{t('ローカル')}</option><option value="lan">LAN</option><option value="cloud">{t('クラウド')}</option><option value="customer">{t('顧客環境')}</option><option value="other">{t('その他')}</option></select></label>
          <label>{t('所有・担当')}<input value={ownerLabel} onChange={(event) => setOwnerLabel(event.target.value)} /></label>
          {kind === 'login' && <fieldset className="span-2 browser-fill-field"><legend>{t('ブラウザでの扱い')}</legend>
            <label>{t('候補に出す範囲')}<select value={browserFillMode} onChange={(event) => setBrowserFillMode(event.target.value as typeof browserFillMode)}>
              <option value="normal">{t('URLの設定に従う')}</option><option value="exactHost">{t('同じホスト名だけ')}</option><option value="never">{t('候補に出さない')}</option>
            </select></label>
          </fieldset>}
          {kind === 'login' && <label className="span-2 auto-type-field">{t('Auto-Type（任意）')}
            <input value={autoTypeSequence} maxLength={AUTO_TYPE_LIMITS.maxSequenceLength} spellCheck={false}
              autoCapitalize="none" autoCorrect="off" aria-invalid={preparedAutoType.error ? 'true' : undefined}
              aria-describedby={preparedAutoType.error ? 'auto-type-help auto-type-error' : 'auto-type-help'}
              onChange={(event) => setAutoTypeSequence(event.target.value)}
              placeholder="{USERNAME}{TAB}{PASSWORD}" />
            <small id="auto-type-help">{t('使用例：')}<code>{'{USERNAME}{TAB}{PASSWORD}'}</code>{t('　待機：')}<code>{'{WAIT:250}'}</code>{t('　多段ログイン：')}<code>{'{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}'}</code>{t('（送信は段ごとに拡張popupで確認、最大4段）　追加欄：')}<code>{t('{S:欄の名前}')}</code>{t('（「サイトへ入力する」に印を付けた欄）')}</small>
            {preparedAutoType.error && <span id="auto-type-error" className="form-error auto-type-error" role="alert">{preparedAutoType.error}</span>}
          </label>}
          {kind === 'login' && <label className="span-2 auto-type-window-field">{t('窓の題（任意）')}
            <input value={autoTypeWindowTitle} maxLength={512} spellCheck={false}
              onChange={(event) => setAutoTypeWindowTitle(event.target.value)} placeholder={t('例：*会計*')} />
            <small>{t('Windows の窓の題へ、大文字小文字を区別せずに当てはめます。')}<code>*</code>{t(' は任意の文字列です。')}</small>
          </label>}
          {kind === 'login' && <label className="span-2 idp-origins-field">{t('OAuth／IdP origin（任意、1行に1つ）')}
            <textarea value={idpOriginsText} onChange={(event) => setIdpOriginsText(event.target.value)} rows={2} spellCheck={false}
              placeholder="https://accounts.google.com" aria-invalid={idpOriginsError ? 'true' : undefined}
              aria-describedby={idpOriginsError ? 'idp-help idp-error' : 'idp-help'} />
            <small id="idp-help">{t('多段ログインやOAuth同意画面が別originへ移る場合、その移動先を登録します。Auto-Typeはこの一覧とURLのorigin内でだけ続行します。')}</small>
            {idpOriginsError && <span id="idp-error" className="form-error" role="alert">{idpOriginsError}</span>}
          </label>}
          <label className="checkbox span-2"><input type="checkbox" checked={favorite} onChange={(event) => setFavorite(event.target.checked)} />{t('お気に入りにする')}</label>
          {kind !== 'group' && (entry && entry.kind !== 'group' && customIcon
            ? <div className="span-2"><CustomIconSection entry={entry} {...customIcon} /></div>
            : !entry && <p className="span-2 file-caption">{t('項目の絵柄は、登録した後にこの画面で手元の画像から付けられます。')}</p>)}
        </>}
        {kind !== 'group' && (entry && entry.kind !== 'group' && attachments
          ? <div className="span-2"><AttachmentsSection entry={entry} {...attachments} acceptDrop /></div>
          : !entry && <p className="span-2 file-caption">{t('添付ファイルは、登録した後にこの画面か詳細の欄で付けられます。')}</p>)}
        </div>
      </details>
      </div>
      <div className="modal-actions"><button type="button" className="secondary" onClick={onClose}>{t('キャンセル')}</button><button type="submit" className="primary" disabled={kind === 'login' && Boolean(preparedAutoType.error || totpError || idpOriginsError)}>{entry ? t('更新する') : t('登録する')}</button></div>
    </form>
    <dialog ref={discardRef} className="modal entry-discard-dialog" role="alertdialog" aria-labelledby="entry-discard-title">
      <h2 id="entry-discard-title">{t('書きかけの変更があります。')}</h2>
      <div className="modal-actions">
        <button type="button" className="secondary" onClick={() => discardRef.current?.close()}>{t('編集に戻る')}</button>
        <button type="button" className="danger-quiet" onClick={() => {
          discardRef.current?.close()
          closeEditor()
        }}>{t('変更を捨てる')}</button>
      </div>
    </dialog>
  </div>
}
