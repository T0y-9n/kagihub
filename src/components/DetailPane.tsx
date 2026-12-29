import { shownDay } from '../features/vault/expiryDay'
import { SiteLink } from './SiteLink'
import { useCopied } from './useCopied'
import { failureText } from '../i18n/failureText'
import { Archive, ArchiveRestore, AlertTriangle, Check, Copy, CopyPlus, Edit3, ExternalLink, Eye, EyeOff, History, KeyRound, Link2, LockKeyhole, LogIn, Maximize2, MoreHorizontal, ShieldCheck, Star, Trash2, Undo2, Upload } from 'lucide-react'
import { createContext, useContext, useEffect, useState } from 'react'
import { copiedFieldKind, noteActivity, type CopiedField } from '../features/vault/activityLog'
import { getFormatLocale, t } from '../i18n'
import { DEFAULT_PASSWORD_MAX_AGE_DAYS, formatDay, PASSWORD_MAX_AGE_CHOICES, passwordAge } from '../features/security/passwordAge'
import { findEntrySecurityIssues } from '../features/security/passwordSecurity'
import { siteBreachFinding, type SiteBreach } from '../features/security/siteBreaches'
import { twoFactorFinding, type TwoFactorSite } from '../features/security/twoFactorSites'
import {
  cardBrand, environmentLabel, isItemKind, itemChoiceText, ITEM_KIND_SPECS, itemExpiry, itemFieldValue, kindLabel, luhnValid,
  EXPIRY_NOTICE_CHOICES, type ItemKind,
} from '../features/vault/itemKinds'
import { envRegistration } from '../features/vault/osEnvironment'
import type { ItemFieldPurpose, VaultEntry, ViewMode } from '../features/vault/types'
import { pendingDeletionNotice, planEntryDeletion } from '../features/vault/entryDeletion'
import { fieldReferenceLabel, parseFieldReference, resolveEntryReferences, resolveFieldReference, type FieldReferenceOptions } from '../features/vault/fieldReferences'
import { displayPath } from '../features/vault/types'
import { AttachmentsSection, type AttachmentHandlers } from './AttachmentsSection'
import { EntryIcon } from './EntryIcon'
import { entryColorDefinition } from '../features/vault/entryColor'
import { IconPickerDialog } from './IconPickerDialog'
import { noticeLabel } from './ItemFieldsEditor'
import { LargeTypeDialog } from './LargeTypeDialog'
import { MarkdownNote } from './MarkdownNote'
import { RelatedItemsSection } from './RelatedItemsSection'
import { TotpPreview } from './TotpPreview'
import { WifiConnectionQrSection } from './WifiConnectionQr'
import { copySecret } from '../features/security/clipboardGuard'
import { lastUsedLabel } from '../features/vault/recentUse'
import { EntryUseContext } from './entryUseContext'
import { canShareByLink } from '../features/sharing/shareLink'
import { isFillOnlySecretField } from '../features/vault/fillOnly'
import { signInAccountDisplay, signInProviderLabel, signInSitesFor } from '../features/vault/signInWith'
import { ClientCertificateSection } from './ClientCertificateSection'
import { openSitePage, sitePageUrl } from '../integrations/sitePage'

interface Props extends AttachmentHandlers {
  entry?: VaultEntry
  onReturnToAudit?: () => void
  allEntries: VaultEntry[]
  /** Items for the related list, archive included; App passes live items as allEntries. */
  relatedEntries?: VaultEntry[]
  mode: ViewMode
  siteRotation?: React.ReactNode
  /** The public breach list kept on this device; matched here, never sent anywhere. */
  siteBreaches?: readonly SiteBreach[]
  /** The public list of sites that accept an authenticator app, kept on this device. */
  twoFactorSites?: readonly TwoFactorSite[]
  onHistory?: () => void
  onTagSelect?: (tag: string) => void
  /** `#RRGGBB` of a tag's color, drawn as a small mark on its chip. */
  tagColor?: (tag: string) => string | undefined
  /** Saves a copy of this login with its secrets empty and opens it for editing. */
  onDuplicate?: () => void
  /** Opens the window that hands chosen fields to someone through an expiring link. */
  onShareLink?: () => void
  onEdit: () => void
  onDelete: () => void
  /** Archives an item, or restores it when it is already archived. */
  onArchive?: () => void
  onOpenRelated?: (id: string) => void
  onRemoveRelated?: (id: string) => void
  /** Saves the icon the person chose for this entry; `undefined` goes back to the guessed icon. */
  onChooseIcon?: (icon: string | undefined) => Promise<void>
  /** Saves the update deadline chosen for this entry's password, in days (0 = none). */
  onChooseMaxAge?: (days: number) => Promise<void>
  /** Saves how many days before a dated item's expiry the notice starts. */
  onChooseNotice?: (days: number) => Promise<void>
  /** Registering an environment-variable item with the OS; only in the Windows desktop app. */
  envOs?: EnvOsActions
  /** Reference targets that the current member may reveal or copy. */
  canUseReference?: FieldReferenceOptions['canUse']
  /** The last use of this item (personal recent-use map or the item's own field). */
  lastUsedAt?: string
  /** Called after a secret of this item is copied; the app records the use. */
  onUsed?: () => void
  /** A re-prompt item not yet confirmed in this unlock: its values, files and note stay hidden. */
  repromptLocked?: boolean
  /** Asks for the vault passphrase or Windows Hello, then shows the values for five minutes. */
  onReprompt?: () => void
  /** A fill-only shared item opened by a member who cannot write: its secret rows carry no value and no buttons. */
  secretsHidden?: boolean
  onImportClientCertificate?: (file: File) => Promise<void>
}

/** A secret row of a fill-only item: the label and where it can be used, never the value, the eye or the copy button. */
function FillOnlyField({ label }: { label: string }) {
  return <div className="secret-field fill-only-field"><div><span className="field-label">{label}</span>
    <span className="field-value masked">{t('拡張で入力できます（値は表示しません）')}</span></div></div>
}

/** The item shown in the pane, so a copy anywhere inside it can be noted in the activity log (kind only, never the value). */
const CopyEntryContext = createContext<VaultEntry | null>(null)

function noteEntryCopy(entry: VaultEntry | null, field: CopiedField) {
  if (entry) noteActivity({ kind: 'copy', space: entry.space, entryId: entry.id, entryTitle: entry.title, field })
}

function SecretField({ label, value, sensitive, hint, multiline, reference, unavailableReason, purpose }: {
  label: string
  /** The field's purpose; only its kind goes into the activity log. */
  purpose?: string
  value: string
  sensitive: boolean
  hint?: React.ReactNode
  multiline?: boolean
  reference?: { label: string; onOpen?: () => void }
  unavailableReason?: string
}) {
  const [visible, setVisible] = useState(!sensitive)
  const { copied, failed, copy: runCopy } = useCopied()
  const [large, setLarge] = useState(false)
  const onUsed = useContext(EntryUseContext)
  const copiedFrom = useContext(CopyEntryContext)
  useEffect(() => {
    if (!visible || !sensitive) return
    const timer = window.setTimeout(() => setVisible(false), 15_000)
    return () => window.clearTimeout(timer)
  }, [visible, sensitive])
  const copy = async () => {
    if (unavailableReason) return
    // A hidden value is a secret: it leaves the clipboard after the chosen delay or when the vault locks.
    if (!await runCopy(() => sensitive ? copySecret(value) : navigator.clipboard.writeText(value))) return
    if (sensitive) onUsed?.()
    noteEntryCopy(copiedFrom, copiedFieldKind(purpose, sensitive))
  }
  return <div className="secret-field">
    <div><span className="field-label">{label}</span>{reference && (!sensitive || !visible)
      ? <button type="button" className="field-reference-label" onClick={reference.onOpen} disabled={!reference.onOpen} aria-label={t('参照先を開く')}>{reference.label}</button>
      : <span className={`field-value ${sensitive && !visible ? 'masked' : ''}${multiline ? ' item-note-body' : ''}`}>{sensitive && !visible ? '••••••••••••••' : value || t('未登録')}</span>}{hint}{failed && <small className="form-error" role="alert">{t('コピーできませんでした。')}</small>}{unavailableReason && <small className="form-error" role="alert">{unavailableReason}</small>}</div>
    {sensitive && <button type="button" className="icon-button" disabled={Boolean(unavailableReason)} onClick={() => setVisible(!visible)} aria-label={visible ? t('{label}を隠す', { label }) : t('{label}を表示', { label })}>{visible ? <EyeOff size={17} /> : <Eye size={17} />}</button>}
    {sensitive && value && <button type="button" className="icon-button" disabled={Boolean(unavailableReason)} onClick={() => setLarge(true)} aria-label={t('{label}を大きく表示', { label })} title={t('大きく表示')}><Maximize2 size={17} /></button>}
    <button type="button" className="icon-button" disabled={Boolean(unavailableReason)} onClick={copy} aria-label={t('{label}をコピー', { label })}>{copied ? <Check size={17} /> : <Copy size={17} />}</button>
    {large && <LargeTypeDialog label={label} value={value} onClose={() => setLarge(false)} />}
  </div>
}

function ReferencedField({ entry, field, allEntries, canUseReference, onOpenReference }: {
  entry: VaultEntry
  field: VaultEntry['fields'][number]
  allEntries: VaultEntry[]
  canUseReference?: FieldReferenceOptions['canUse']
  onOpenReference?: (id: string) => void
}) {
  const parsed = parseFieldReference(field.value)
  if (!parsed) return <SecretField label={t(field.label)} value={field.value} sensitive={field.sensitive} purpose={field.purpose} />
  let reference: ReturnType<typeof fieldReferenceLabel> = null
  let value = ''
  let unavailableReason = ''
  try {
    reference = fieldReferenceLabel(field.value, allEntries, entry)
    value = resolveFieldReference(field.value, allEntries, { source: entry, canUse: canUseReference })
  } catch (error) {
    unavailableReason = failureText(error, t('参照先を使えません'))
  }
  return <SecretField label={t(field.label)} value={value} sensitive={field.sensitive} unavailableReason={unavailableReason} purpose={field.purpose}
    reference={reference ? { label: reference.label, onOpen: onOpenReference ? () => onOpenReference(reference!.targetId) : undefined } : undefined} />
}

function TotpField({ entry, field, allEntries, canUseReference, onOpenReference }: {
  entry: VaultEntry
  field: VaultEntry['fields'][number]
  allEntries: VaultEntry[]
  canUseReference?: FieldReferenceOptions['canUse']
  onOpenReference?: (id: string) => void
}) {
  const copiedFrom = useContext(CopyEntryContext)
  let uri = field.value
  let reference: ReturnType<typeof fieldReferenceLabel> = null
  let unavailableReason = ''
  if (parseFieldReference(field.value)) {
    try {
      reference = fieldReferenceLabel(field.value, allEntries, entry)
      uri = resolveFieldReference(field.value, allEntries, { source: entry, canUse: canUseReference })
    } catch (error) {
      uri = ''
      unavailableReason = failureText(error, t('参照先を使えません'))
    }
  }
  return <div className="secret-field totp-detail"><div><span className="field-label">{t(field.label)}</span>
    {reference && <button type="button" className="field-reference-label"
      onClick={onOpenReference ? () => onOpenReference(reference!.targetId) : undefined}
      disabled={!onOpenReference} aria-label={t('参照先を開く')}>{reference.label}</button>}
    {unavailableReason ? <small className="form-error" role="alert">{unavailableReason}</small> : <TotpPreview uri={uri} onCopied={() => noteEntryCopy(copiedFrom, 'totp')} />}
  </div></div>
}

/** How long is left, in words: red once passed, yellow inside the notice period. */
function expiryText(daysLeft: number): string {
  if (daysLeft < 0) return t('{value}日前に切れています', { value: -daysLeft })
  return daysLeft === 0 ? t('今日で切れます') : t('あと{daysLeft}日', { daysLeft })
}

/** The fields of a non-login item in the kind's order; anything else it carries comes after, as stored. */
function ItemFields({ entry, kind, allEntries, canUseReference, onOpenReference, secretsHidden }: {
  entry: VaultEntry
  kind: ItemKind
  secretsHidden?: boolean
  allEntries: VaultEntry[]
  canUseReference?: FieldReferenceOptions['canUse']
  onOpenReference?: (id: string) => void
}) {
  const spec = ITEM_KIND_SPECS[kind]
  const known = new Set<string>([...spec.fields.map(field => field.purpose), 'expiry-notice-days', 'env-registration'])
  const shown = (purpose: ItemFieldPurpose) => itemChoiceText(kind, purpose, itemFieldValue(entry, purpose))
  const number = itemFieldValue(entry, 'card-number').replace(/[\s-]/g, '')
  const cardHint = number.length >= 4 && <small className={`card-number-hint ${luhnValid(number) ? '' : 'warning'}`}>
    {cardBrand(number) ?? t('ブランド不明')}{!luhnValid(number) && number.length >= 12 && t('・番号の最後の桁が合いません')}</small>
  return <div className="detail-section"><h3>{t(spec.label)}</h3>
    {spec.fields.map((field) => {
      const stored = entry.fields.find(item => item.purpose === field.purpose)
      if (secretsHidden && isFillOnlySecretField({ purpose: field.purpose, sensitive: stored?.sensitive ?? field.sensitive })) {
        return <FillOnlyField key={field.purpose} label={t(field.label)} />
      }
      const value = shown(field.purpose)
      if (stored && parseFieldReference(stored.value)) {
        return <ReferencedField key={field.purpose} entry={entry} field={stored} allEntries={allEntries}
          canUseReference={canUseReference} onOpenReference={onOpenReference} />
      }
      if (field.purpose === 'note-body' && value && !stored?.sensitive) {
        return <div className="note-field" key={field.purpose}><span className="field-label">{t(field.label)}</span><MarkdownNote label={t(field.label)} value={value} copyable onCopied={() => noteEntryCopy(entry, 'note')} /></div>
      }
      if (field.purpose === 'passkey-private-key') {
        return <div className="secret-field" key={field.purpose}><div><span className="field-label">{t('秘密鍵')}</span>
          <span className="field-value masked">{t('金庫内に保存されています')}</span></div></div>
      }
      return <SecretField key={field.purpose} label={t(field.label)} value={value} purpose={field.purpose}
        sensitive={stored?.sensitive ?? field.sensitive} multiline={field.input === 'multiline'} hint={field.input === 'card-number' ? cardHint : undefined} />
    })}
    {entry.fields.filter(field => !known.has(field.purpose)).map((field) => secretsHidden && isFillOnlySecretField(field)
      ? <FillOnlyField key={field.id} label={t(field.label)} />
      : <ReferencedField key={field.id} entry={entry} field={field} allEntries={allEntries}
        canUseReference={canUseReference} onOpenReference={onOpenReference} />)}
    {kind === 'passkey' && <div className="secret-field"><div><span className="field-label">{t('作った日')}</span>
      <span className="field-value">{entry.createdAt ? formatAt(entry.createdAt) : t('記録なし')}</span></div></div>}
  </div>
}

/** What the detail needs to offer the OS registration; absent outside the Windows desktop app. */
export interface EnvOsActions {
  /** This PC's name (COMPUTERNAME); the registry is per PC while the vault syncs across PCs. */
  computer: string | null
  busy: boolean
  onRegister: () => void
  onUnregister: () => void
}

function formatAt(iso: string): string {
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString(getFormatLocale(), { dateStyle: 'medium', timeStyle: 'short' })
}

/** Registering the item with the OS: the warning, where it is registered now, and the two buttons. */
function EnvOsSection({ entry, envOs }: { entry: VaultEntry; envOs?: EnvOsActions }) {
  const registration = envRegistration(entry)
  const name = itemFieldValue(entry, 'env-name')
  const here = Boolean(registration && envOs?.computer && registration.computer === envOs.computer)
  const status = !registration ? t('OS には登録していません。')
    : here ? t('この PC に {name} として登録中（{formatAt}）', { name: registration.name, formatAt: formatAt(registration.at) })
      : envOs ? t('別の PC（{value}）で {name} として登録中（{formatAt}）。この PC からは外せません。', { value: registration.computer || t('名前不明'), name: registration.name, formatAt: formatAt(registration.at) })
        : t('PC「{value}」で {name} として登録中（{formatAt}）', { value: registration.computer || t('名前不明'), name: registration.name, formatAt: formatAt(registration.at) })
  return <div className="detail-section env-os-section"><h3>{t('OS への登録')}</h3>
    <p className="env-os-warning"><AlertTriangle size={16} aria-hidden="true" /><span>{t('OS に登録した値は、この Windows の利用者で動くどのプログラムからも平文で読めます。必要な間だけ登録し、要らなくなったら外してください。')}</span></p>
    <p className={`env-os-status ${registration ? 'registered' : ''}`} role="status">{status}</p>
    {here && registration && registration.name !== name && <p className="env-os-hint warning">{t('名前を変えたので、OS には古い名前のまま残っています。「OS から外す」を押してから登録し直してください。')}</p>}
    {here && registration?.name === name && <p className="env-os-hint">{t('値を変えた時は、もう一度「OS に登録する」を押すと書き換えます。新しく開いた端末から見えます。')}</p>}
    {envOs ? <div className="env-os-actions">
      <button type="button" className="secondary" disabled={envOs.busy} onClick={envOs.onRegister}><Upload size={16} />{t('OS に登録する')}</button>
      {here && <button type="button" className="danger-quiet" disabled={envOs.busy} onClick={envOs.onUnregister}><Undo2 size={16} />{t('OS から外す')}</button>}
    </div> : <p className="env-os-hint">{t('OS への登録は Windows のデスクトップ版でできます（ブラウザからは OS に届きません）。')}</p>}
  </div>
}

function ExpirySection({ entry, onChooseNotice }: { entry: VaultEntry; onChooseNotice?: (days: number) => Promise<void> }) {
  const expiry = itemExpiry(entry)
  if (!expiry) return null
  const choices: readonly number[] = EXPIRY_NOTICE_CHOICES
  return <div className="detail-section"><h3>{t('有効期限')}</h3>
    <div className={`item-expiry ${expiry.state}`} role={expiry.state === 'ok' ? undefined : 'status'}>
      <span><strong>{shownDay(expiry.expiresOn)}</strong>{t('まで・{expiryText}', { expiryText: expiryText(expiry.daysLeft) })}</span>
      <label>{t('知らせ始め')}<select aria-label={t('期限の知らせ')} value={String(expiry.noticeDays)} disabled={!onChooseNotice}
        onChange={(event) => { void onChooseNotice?.(Number(event.target.value)) }}>
        {!choices.includes(expiry.noticeDays) && <option value={expiry.noticeDays}>{noticeLabel(expiry.noticeDays)}</option>}
        {choices.map((days) => <option key={days} value={days}>{noticeLabel(days)}</option>)}
      </select></label>
    </div>
  </div>
}

function SignInWithSection({ entry, allEntries, onOpen }: { entry: VaultEntry; allEntries: VaultEntry[]; onOpen?: (id: string) => void }) {
  const account = entry.signInWith ? signInAccountDisplay(entry, allEntries) : null
  const sites = signInSitesFor(allEntries, entry)
  if (!account && sites.length === 0) return null
  return <div className="detail-section sign-in-with-section"><h3>{t('入り方')}</h3>
    {entry.signInWith && <div className="sign-in-with-method"><LogIn size={17} aria-hidden="true" />
      <span>{t('{provider} でログイン', { provider: signInProviderLabel(entry.signInWith.provider) })}{account && ': '}{account?.state === 'linked' && onOpen
        ? <button type="button" className="link-button" onClick={() => onOpen(account.entryId)}>{account.label}</button>
        : account?.label}</span></div>}
    {sites.length > 0 && <p>{t('このアカウントで入るサイト {count}件', { count: sites.length })}</p>}
  </div>
}

function DetailSiteLink({ url }: { url: string }) {
  const [openError, setOpenError] = useState(false)
  let href: string
  try { href = sitePageUrl(url) }
  catch { return <p className="url-link url-text"><span>{url}</span></p> }

  return <><a className="url-link" href={href} target="_blank" rel="noreferrer" onClick={event => {
    event.preventDefault()
    setOpenError(false)
    void openSitePage(href).catch(() => setOpenError(true))
  }}><span>{url}</span><ExternalLink size={15} aria-hidden="true" /></a>
    {openError && <p className="url-link form-error" role="status">{t('リンクを開けませんでした。')}</p>}
  </>
}

export function DetailPane({ entry, onReturnToAudit, allEntries, relatedEntries, mode, onEdit, onDelete, onArchive, onOpenRelated, onRemoveRelated, siteRotation, siteBreaches, twoFactorSites, onHistory, onTagSelect, tagColor, onDuplicate, onShareLink, onChooseIcon, onChooseMaxAge, onChooseNotice, onAttach, onSaveAttachment, onViewAttachment, onAttachmentPreviewActivityChange, attachmentPreviewCloseToken, onRemoveAttachment, envOs, canUseReference, secretsHidden, repromptLocked = false, onReprompt, lastUsedAt, onUsed, onImportClientCertificate }: Props) {
  const [pickingIcon, setPickingIcon] = useState(false)
  if (!entry) return <aside className="pane detail-pane empty-detail"><div className="empty-state"><KeyRound size={28} /><p>{t('項目を選ぶと詳細が表示されます')}</p></div></aside>
  const resolveVisible = (value: string, fallback: string): string => {
    try { return resolveFieldReference(value, allEntries, { source: entry, canUse: canUseReference }) }
    catch { return parseFieldReference(value) ? fallback : value }
  }
  const visibleTitle = resolveVisible(entry.title, t('参照を解けない項目'))
  const visibleUrl = resolveVisible(entry.url, '')
  // A sign-in-with item has no password of its own; its empty login ID and password rows only read as missing data.
  const credentialFields = entry.signInWith
    ? entry.fields.filter((field) => !((field.purpose === 'username' || field.purpose === 'password') && field.value === ''))
    : entry.fields
  const visibleDescription = resolveVisible(entry.description, t('参照先を使えません'))
  const deletionPending = planEntryDeletion(allEntries, entry).status === 'pending-rotation'
  // A fill-only item keeps the share button but greyed out, with the reason as its tooltip.
  const shareAllowed = canShareByLink(entry)
  let resolvedEntry = entry
  try { resolvedEntry = resolveEntryReferences(entry, allEntries, { canUse: canUseReference }) } catch { /* Each field shows its own refusal below. */ }
  const breachFinding = siteBreaches ? siteBreachFinding(resolvedEntry, siteBreaches) : null
  const tfaFinding = twoFactorSites ? twoFactorFinding(entry, twoFactorSites) : null
  const findings = [...(breachFinding ? [breachFinding] : []),
    ...findEntrySecurityIssues(entry, allEntries, new Date(), { canUse: canUseReference }), ...(tfaFinding ? [tfaFinding] : [])]
  const age = passwordAge(entry)
  const path = displayPath(allEntries.filter(item => item.space === entry.space), entry.id)
  const color = entry.kind === 'group' ? undefined : entryColorDefinition(entry.color)
  return <EntryUseContext.Provider value={onUsed}><CopyEntryContext.Provider value={entry}><aside className="pane detail-pane" aria-label={t('資格情報の詳細')}>
    {onReturnToAudit && <button type="button" className="text-button detail-return-to-audit" onClick={onReturnToAudit}>{t('点検へ戻る')}</button>}
    <div className="detail-hero">
      {onChooseIcon
        ? <button type="button" className={`entry-icon large ${entry.kind} icon-choose`} onClick={() => setPickingIcon(true)}
          aria-label={t('アイコンを選ぶ')} title={t('アイコンを選ぶ')}><EntryIcon title={entry.title} url={entry.url} kind={entry.kind} icon={entry.icon} customIcon={entry.customIcon} space={entry.space} size={23} /></button>
        : <div className={`entry-icon large ${entry.kind}`}><EntryIcon title={entry.title} url={entry.url} kind={entry.kind} icon={entry.icon} customIcon={entry.customIcon} space={entry.space} size={23} /></div>}
      <div className={entry.archived ? 'detail-title is-archived' : 'detail-title'}><span className="eyebrow">{kindLabel(entry.kind)}</span>
        {entry.archived && <span className="archived-item-chip">{t('アーカイブ済み')}</span>}
        {color && <span className="entry-color-chip" title={t('項目の色')}><span className="entry-color-dot" aria-hidden="true" style={{ background: color.hex }} />{t(color.label)}</span>}
        <h2 title={visibleTitle}>{visibleTitle}</h2></div>
      {entry.favorite && <Star className="favorite" size={18} fill="currentColor" role="img" aria-label={t('お気に入り')} />}
      <div className="detail-actions">
        <button type="button" className="primary small detail-edit" disabled={Boolean(entry.siteRotation)} onClick={onEdit}><Edit3 size={16} />{t('編集')}</button>
        <details key={entry.space + '/' + entry.id} className="detail-action-menu"
          onBlur={event => {
            if (!event.currentTarget.contains(event.relatedTarget)) event.currentTarget.open = false
          }}
          onKeyDown={event => {
            if (!event.currentTarget.open || event.key !== 'Escape') return
            event.preventDefault()
            event.stopPropagation()
            event.currentTarget.open = false
            event.currentTarget.querySelector('summary')?.focus()
          }}>
          <summary className="icon-button" aria-label={t('その他の操作')} title={t('その他の操作')}><MoreHorizontal size={20} aria-hidden="true" /></summary>
          <div className="detail-action-list" onClick={event => {
            if (!(event.target instanceof Element) || !event.target.closest('button:not(:disabled)')) return
            const menu = event.currentTarget.parentElement
            menu?.removeAttribute('open')
            menu?.querySelector('summary')?.focus()
          }}>
            {onHistory && <button type="button" className="secondary" onClick={onHistory}><History size={16} />{t('履歴・復元')}</button>}
            {entry.kind === 'login' && onDuplicate && !secretsHidden && <button type="button" className="secondary" onClick={onDuplicate} title={t('写しを作る（パスワードは空）')}><CopyPlus size={16} />{t('複製')}</button>}
            {onShareLink && !secretsHidden && <button type="button" className="secondary" disabled={!shareAllowed.allowed} onClick={onShareLink} title={shareAllowed.allowed ? t('期限と回数つきのリンクで渡す') : t(shareAllowed.reason)}><Link2 size={16} />{t('リンクで渡す')}</button>}
            {entry.kind !== 'group' && onArchive && <button type="button" className="secondary" onClick={onArchive}>{entry.archived ? <ArchiveRestore size={16} /> : <Archive size={16} />}{entry.archived ? t('アーカイブから戻す') : t('アーカイブする')}</button>}
            <div className="detail-destructive-action">
              <button type="button" className="danger-quiet" disabled={deletionPending} aria-describedby={deletionPending ? 'delete-pending-notice' : undefined} onClick={onDelete}><Trash2 size={16} />{t('削除')}</button>
            </div>
          </div>
        </details>
      </div>
    </div>
    <div className="full-path" title={path}>{path}</div>
    {lastUsedAt && <small className="detail-last-used">{t('最後に使った: {when}', { when: lastUsedLabel(lastUsedAt) })}</small>}
    {visibleUrl && <DetailSiteLink key={visibleUrl} url={visibleUrl} />}
    <SignInWithSection entry={entry} allEntries={allEntries} onOpen={onOpenRelated} />
    {repromptLocked ? <div className="detail-section reprompt-locked"><h3>{t('見る前に確かめる項目')}</h3>
      <p className="field-hint">{t('この項目の値・添付・メモは、金庫のパスフレーズか Windows Hello で確かめてから表示します。確かめると 5 分間は聞き直しません。')}</p>
      <button type="button" className="secondary" onClick={onReprompt} aria-label={t('{title}の値を確かめて表示', { title: visibleTitle })}><LockKeyhole size={16} />{t('確かめて表示')}</button></div>
    : <>
    {isItemKind(entry.kind) && <><ItemFields entry={entry} kind={entry.kind} allEntries={allEntries}
      canUseReference={canUseReference} onOpenReference={onOpenRelated} secretsHidden={secretsHidden} />
      {entry.kind === 'wifi' && !secretsHidden && <WifiConnectionQrSection entry={entry} allEntries={allEntries} canUseReference={canUseReference} />}
      <ExpirySection entry={entry} onChooseNotice={onChooseNotice} /></>}
    {(entry.kind === 'card' || entry.kind === 'identity') && <p className="browser-fill-hint">{t('ブラウザで入れられます')}</p>}
    {entry.kind === 'env' && !secretsHidden && <EnvOsSection entry={entry} envOs={envOs} />}
    {!isItemKind(entry.kind) && credentialFields.length > 0 && <div className="detail-section"><h3>{t('資格情報・接続設定')}</h3>{credentialFields.map((field) => secretsHidden && isFillOnlySecretField(field)
      ? <FillOnlyField key={field.id} label={t(field.label)} />
      : field.purpose === 'otp-secret'
      ? <TotpField key={field.id} entry={entry} field={field} allEntries={allEntries}
        canUseReference={canUseReference} onOpenReference={onOpenRelated} />
      : <ReferencedField key={field.id} entry={entry} field={field} allEntries={allEntries} canUseReference={canUseReference} onOpenReference={onOpenRelated} />)}</div>}
    </>}
    {entry.kind === 'login' && !entry.archived && entry.signInWith && <div className="detail-section security-section"><h3>{t('安全性（端末内で確認）')}</h3><p className="field-hint">{t('パスワードを持たない入り方のため、弱さ・使い回し・漏えいの点検の対象外です。入る先のアカウントの項目で確かめてください。')}</p></div>}
    {entry.kind === 'login' && !entry.archived && !entry.signInWith && !secretsHidden && <div className="detail-section security-section"><h3>{t('安全性（端末内で確認）')}</h3>{age && <div className="password-age-row">
      <span>{t('最後に変えた日')} <strong>{formatDay(age.changedAt)}</strong>{!age.recorded && <small>{t('変えた日の記録が無いため、最終更新日で数えています')}</small>}</span>
      <label>{t('更新の期限')}<select aria-label={t('パスワードの更新期限')} value={String(age.maxAgeDays)} disabled={!onChooseMaxAge}
        onChange={(event) => { void onChooseMaxAge?.(Number(event.target.value)) }}>
        {PASSWORD_MAX_AGE_CHOICES.map((days) => <option key={days} value={days}>{days === 0 ? t('期限なし') : t('{days}日{value}', { days, value: days === DEFAULT_PASSWORD_MAX_AGE_DAYS ? t('（既定）') : '' })}</option>)}
      </select></label>
    </div>}{findings.length === 0 ? <div className="security-clear"><ShieldCheck size={18} /><div><strong>{t('問題は見つかりません')}</strong><span>{t('保存内容を外部サービスへ送らず確認しました。')}</span></div></div> : <div className="security-findings">{findings.map((finding) => <div className={`security-finding ${finding.level}`} key={finding.code}><AlertTriangle size={17} /><div><strong>{finding.title}</strong><span>{finding.detail}</span>{finding.relatedPaths && <ul>{finding.relatedPaths.map((path) => <li key={path}>{path}</li>)}</ul>}{finding.link && <SiteLink className="finding-link" url={finding.link}>{t('設定の手引き（サイトの説明）')}</SiteLink>}</div></div>)}</div>}</div>}
    {!repromptLocked && <>
    {entry.kind === 'client-certificate' && !secretsHidden && <ClientCertificateSection entry={entry} onReadAttachment={onViewAttachment} onImport={onImportClientCertificate} />}
    <AttachmentsSection key={`attachments-${attachmentPreviewCloseToken ?? 0}`} entry={entry} onAttach={onAttach} onSaveAttachment={onSaveAttachment} onViewAttachment={onViewAttachment}
      onAttachmentPreviewActivityChange={onAttachmentPreviewActivityChange} onRemoveAttachment={onRemoveAttachment} />

    <RelatedItemsSection entry={entry} allEntries={relatedEntries ?? allEntries} onOpen={onOpenRelated} onRemove={onRemoveRelated} />
    {visibleDescription && <div className="detail-section"><h3>{t('メモ')}</h3><MarkdownNote label={t('メモ')} value={visibleDescription} /></div>}</>}
    {mode === 'advanced' && <div className="detail-section advanced-details"><h3>{t('詳細情報')}</h3><dl><div><dt>{t('環境')}</dt><dd>{environmentLabel(entry.environment)}</dd></div><div><dt>{t('所有')}</dt><dd>{entry.ownerLabel || t('未設定')}</dd></div>{entry.kind === 'login' && <div><dt>{t('ブラウザ')}</dt><dd>{entry.browserFill?.mode === 'never' ? t('候補に出さない')
      : entry.browserFill?.mode === 'exactHost' ? t('同じホスト名だけ') : t('URLの設定に従う')}</dd></div>}<div><dt>{t('タグ')}</dt><dd>{entry.tags.length > 0
      ? <span className="detail-tags">{entry.tags.map(tag => <button type="button" className="detail-tag" key={tag} aria-label={t('タグ「{tag}」で一覧を絞り込む', { tag })} onClick={() => onTagSelect?.(tag)}>{tagColor?.(tag) && <span className="tag-color-dot" aria-hidden="true" style={{ background: tagColor(tag) }} />}{tag}</button>)}</span>
      : t('なし')}</dd></div><div><dt>{t('更新')}</dt><dd>{new Date(entry.updatedAt).toLocaleString(getFormatLocale())}</dd></div></dl></div>}
    {siteRotation}
    {deletionPending && <p id="delete-pending-notice">{t(pendingDeletionNotice)}</p>}
    {pickingIcon && onChooseIcon && <IconPickerDialog title={entry.title} url={entry.url} kind={entry.kind} current={entry.icon}
      onClose={() => setPickingIcon(false)} onChoose={(icon) => { void onChooseIcon(icon).then(() => setPickingIcon(false)) }} />}
  </aside></CopyEntryContext.Provider></EntryUseContext.Provider>
}
