import { shownDay } from '../features/vault/expiryDay'
import { ChevronRight, Clock3, Cloud, KeyRound, LoaderCircle, Settings, Users, X } from 'lucide-react'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { AUTO_LOCK_OPTIONS, type AutoLockMinutes } from '../features/security/autoLock'
import { DEFAULT_SIGNING_HOURS, SIGNING_HOUR_OPTIONS, type SigningHours } from '../features/security/signingLifetime'
import { CLIPBOARD_CLEAR_CHOICES, DEFAULT_CLIPBOARD_CLEAR, clipboardClearLabel, type ClipboardClearSeconds } from '../features/security/clipboardClearDelay'
import { checkPasswordBreaches, type BreachReport } from '../features/security/breachCheck'
import { buildPasswordAgeAudit, DEFAULT_PASSWORD_MAX_AGE_DAYS, formatDay } from '../features/security/passwordAge'
import { buildPasswordAudit } from '../features/security/passwordSecurity'
import { findSimilarPasswordGroups } from '../features/security/similarPasswords'
import { rowsStillThere } from '../features/security/breachedStillThere'
import { AUDIT_KIND_LABELS, auditIgnoredKinds, buildVaultSafetyScore, isAuditIgnored } from '../features/security/securityAudit'
import { buildSiteBreachAudit } from '../features/security/siteBreaches'
import type { EmergencyAccessSummary } from '../features/security/emergencyAccessCode'
import { buildTwoFactorAudit } from '../features/security/twoFactorSites'
import { buildUnsecuredSiteAudit } from '../features/security/unsecuredSites'
import type { SiteBreachState, TwoFactorState } from '../features/security/useSiteBreaches'
import { buildDateExpiryAudit } from '../features/vault/dateExpiry'
import { findDuplicateEntryGroups, type DuplicateEntryGroup } from '../features/vault/duplicateEntries'
import type { AuditKind, SpaceKind, VaultEntry } from '../features/vault/types'
import { DuplicateEntriesAudit } from './DuplicateEntriesAudit'
import { EmailBreachWatch } from './EmailBreachWatch'
import type { EmailBreachWatch as EmailBreachWatchSetting, HibpTransport } from '../features/security/emailBreaches'
import { DesktopSecuritySettings, type WindowsHelloSettingsControl } from './DesktopSecuritySettings'
import { EntryHistoryLimitSettings, type EntryHistoryLimitControl } from './EntryHistoryLimitSettings'
import { CaptureProtectionSettings } from './CaptureProtectionSettings'
import { AboutKagiHub } from './AboutKagiHub'
import { ReleaseNoticeSettings } from './ReleaseNotice'
import { VaultStatistics } from './VaultStatistics'
import { SigningAuditSettings } from './SigningAuditSettings'
import { getFormatLocale, LANGUAGES, chooseLocale, isLocale, t, tKey, useLocale, sentenceGap } from '../i18n'

const SETTINGS_SECTIONS = [
  ['unlock', tKey('開け方と自動ロック')],
  ['recovery', tKey('もしもの備え')],
  ['audit', tKey('点検と知らせ')],
  ['entries', tKey('項目の扱い')],
  ['display', tKey('表示')],
  ['connections', tKey('つなぐ先')],
  ['about', tKey('このアプリについて')],
] as const

type SettingsSection = typeof SETTINGS_SECTIONS[number][0]

const auditKey = (space: SpaceKind, id: string) => `${space}/${id}`

function passwordKinds(row: ReturnType<typeof buildPasswordAudit>[number]): AuditKind[] {
  return [row.strength === 'weak' || row.strength === 'empty' ? 'weak' : null, row.reuseCount ? 'reused' : null]
    .filter((kind): kind is AuditKind => kind !== null)
}

function AuditSection({ className, id, title, clear, children, 'aria-live': live }: {
  className: string
  id: string
  title: string
  clear: boolean
  'aria-live'?: "polite"
  children: ReactNode
}) {
  return <section className={className} aria-labelledby={id} aria-live={live}>
    {clear ? <details className="clear-audit-section">
      <summary id={id}>{t('{title} — 該当なし', { title })}</summary>
      {children}
    </details> : <><h3 id={id} tabIndex={-1}>{title}</h3>{children}</>}
  </section>
}

function AuditListItem({ entry, path, detail, kinds, canWriteShared, onOpen, onIgnore, onUpgradeHttps }: {
  entry: VaultEntry
  path: string
  detail: ReactNode
  kinds: AuditKind[]
  canWriteShared: boolean
  onOpen: () => void
  onIgnore?: (entry: VaultEntry, kinds: AuditKind[], ignored: boolean) => void | Promise<void>
  /** Shown only on the unsecured-websites rows: rewrites the http addresses to https. */
  onUpgradeHttps?: (entry: VaultEntry) => void | Promise<void>
}) {
  const canChange = entry.space === 'personal' || canWriteShared
  return <li className="security-audit-row">
    <button type="button" className="security-audit-open" onClick={onOpen}>
      <span><strong>{path}</strong><small>{detail}</small></span><ChevronRight size={18} aria-hidden="true" />
    </button>
    {onUpgradeHttps && <button type="button" className="security-audit-fix" disabled={!canChange}
      aria-label={t('{title}をhttps://に直す', { title: entry.title })} onClick={() => void onUpgradeHttps(entry)}>{t('https:// に直す')}</button>}
    <button type="button" className="security-audit-ignore" disabled={!onIgnore || !canChange}
      aria-label={t('{title}をこの点検から外す', { title: entry.title })} onClick={() => void onIgnore?.(entry, kinds, true)}>{t('この点検から外す')}</button>
  </li>
}

export function SecuritySettingsDialog({ entries, siteBreaches, twoFactor, listAuto = true, onListAutoChange, breachAlert = true, onBreachAlertChange, clipboardClear = DEFAULT_CLIPBOARD_CLEAR, onClipboardClearChange, emailBreachWatch, emailBreachTransport, onEmailBreachWatchChange, signingTime, lockWithComputer = true, onLockWithComputerChange, desktopControls = false, windowsHello, travelMode = false, onTravelModeRequest, onEmergencyKitRequest, onActivityLogRequest, onWindowsPasskeyRequest, emergencyAccess, onEmergencyAccessRequest, onEmergencyAccessRevoke, value, onOpenEntry, onOpenUnlockKeyChange, onAuditIgnore, onUpgradeHttps, onMergeDuplicate, canMergeShared = false, entryHistory, spaceProfileSettings, shareRelaySetting, equivalentDomainsSetting, securityKeySetting, myNumberCardSetting, companySigningSetting, autoBackupSettings, onSearch, onCountDeleted, onChange, onClose, auditOnly = false, openShareRelay = false, openEntryHistory = false, onOpenSync, onOpenCodeWorks, staffDevices }: {
  entries: VaultEntry[]
  siteBreaches?: SiteBreachState
  twoFactor?: TwoFactorState
  /** Whether the public lists are fetched once a day by themselves on this device. */
  listAuto?: boolean
  onListAutoChange?: (next: boolean) => void
  /** Whether a breach found for a login raises the alert window at once on this device. */
  breachAlert?: boolean
  onBreachAlertChange?: (next: boolean) => void
  /** Whether locking the computer or waking it from sleep locks the vault (desktop only). */
  lockWithComputer?: boolean
  signingTime?: { hours: SigningHours; change: (hours: SigningHours) => void }
  onLockWithComputerChange?: (next: boolean) => void
  desktopControls?: boolean
  windowsHello?: WindowsHelloSettingsControl
  /** Whether travel mode is on for this device. */
  travelMode?: boolean
  /** Opens the password check that turns travel mode on or off. */
  onTravelModeRequest?: () => void
  /** Opens the printable emergency kit for this vault. */
  onEmergencyKitRequest?: () => void
  /** Opens the activity log window (when, which item, what was done). */
  onActivityLogRequest?: () => void
  /** Opens the Windows passkey provider settings (desktop only). */
  onWindowsPasskeyRequest?: () => void
  /** The emergency access code on this device (null when none); the code itself is never here. */
  emergencyAccess?: EmergencyAccessSummary | null
  /** Opens the window that makes (or makes again) the emergency access code after the passphrase check. */
  onEmergencyAccessRequest?: () => void
  /** Revokes the emergency access code on this device. */
  onEmergencyAccessRevoke?: () => void
  onOpenEntry: (space: SpaceKind, id: string) => void
  onAuditIgnore?: (entry: VaultEntry, kinds: AuditKind[], ignored: boolean) => void | Promise<void>
  /** Rewrites the unsecured http addresses of an entry to https and saves it (the history keeps the old one). */
  onUpgradeHttps?: (entry: VaultEntry) => void | Promise<void>
  onMergeDuplicate?: (group: DuplicateEntryGroup, keeperId: string) => Promise<void>
  canMergeShared?: boolean
  /** Per-space limit on item history kept inside the encrypted vault. */
  entryHistory?: EntryHistoryLimitControl
  /** Closes the window and searches one space (the pressable counts of the statistics). */
  onSearch?: (space: SpaceKind, query: string) => void
  /** Reads how many items each space holds in the recently-deleted store (the statistics). */
  onCountDeleted?: () => Promise<Record<SpaceKind, number>>
  onOpenUnlockKeyChange?: () => void
  value: AutoLockMinutes
  onChange: (value: AutoLockMinutes) => void
  /** How long a copied secret stays on the clipboard (kept in the encrypted personal settings). */
  clipboardClear?: ClipboardClearSeconds
  /** Saves a new clipboard clear delay; without it the choice is not shown. */
  onClipboardClearChange?: (choice: ClipboardClearSeconds) => void
  /** The e-mail breach watch setting (kept in the encrypted personal settings); without the handler the section is not shown. */
  emailBreachWatch?: EmailBreachWatchSetting
  /** How the desktop app reaches HIBP; missing in the browser version. */
  emailBreachTransport?: HibpTransport
  onEmailBreachWatchChange?: (next: EmailBreachWatchSetting) => void | Promise<void>
  /** Per-space default user name and description (rendered by the caller, which owns saving). */
  spaceProfileSettings?: ReactNode
  /** Automatic backup controls (desktop only; rendered by the caller, which owns the device setting). */
  autoBackupSettings?: ReactNode
  /** The share-link relay address (rendered by the caller, which owns saving). */
  shareRelaySetting?: ReactNode
  /** Equivalent domains section (EquivalentDomainsSetting; the caller owns saving). */
  equivalentDomainsSetting?: ReactNode
  securityKeySetting?: ReactNode
  /** My Number card unlock section (MyNumberCardSetting). */
  myNumberCardSetting?: ReactNode
  companySigningSetting?: ReactNode
  onClose: () => void
  auditOnly?: boolean
  openShareRelay?: boolean
  /** Opens on the page with the item history, where a Vault can be made smaller. */
  openEntryHistory?: boolean
  onOpenSync?: () => void
  onOpenCodeWorks?: () => void
  staffDevices?: { label: string; description: string; onOpen: () => void }
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  // The findings (breaches, expiry, similar passwords, ...) live in a window of their
  // own so the settings come first.
  const auditDialog = useRef<HTMLDialogElement>(null)
  const content = useRef<HTMLDivElement>(null)
  const [section, setSection] = useState<SettingsSection>(openShareRelay || openEntryHistory ? 'entries' : 'unlock')
  const selectSection = (next: SettingsSection) => {
    setSection(next)
    if (content.current) content.current.scrollTop = 0
  }
  const openAudit = () => { if (auditDialog.current && !auditDialog.current.open) auditDialog.current.showModal() }
  const closeAudit = () => {
    if (auditOnly) onClose()
    else if (auditDialog.current?.open) auditDialog.current.close()
  }
  useEffect(() => {
    const initialDialog = auditOnly ? auditDialog.current : dialog.current
    if (initialDialog && !initialDialog.open) initialDialog.showModal()
    if (openShareRelay) content.current?.querySelector<HTMLInputElement>('input[name="share-relay-url"]')?.focus()
  }, [auditOnly, openShareRelay])
  const rows = useMemo(() => buildPasswordAudit(entries), [entries])
  const expired = useMemo(() => buildPasswordAgeAudit(entries), [entries])
  // The general expiry and the card, identity and license dates, in one list (Watchtower's "Expiring items").
  const dateAudit = useMemo(() => buildDateExpiryAudit(entries), [entries])
  const breachList = siteBreaches?.list ?? null
  const breachRows = useMemo(() => buildSiteBreachAudit(entries, breachList?.breaches ?? []), [entries, breachList])
  const tfaList = twoFactor?.list ?? null
  const tfaRows = useMemo(() => buildTwoFactorAudit(entries, tfaList?.sites ?? []), [entries, tfaList])
  const duplicateGroups = useMemo(() => findDuplicateEntryGroups(entries), [entries])
  const httpRows = useMemo(() => buildUnsecuredSiteAudit(entries), [entries])
  const locale = useLocale()
  // Entries taken out of this audit are already left out by findSimilarPasswordGroups.
  const similarGroups = useMemo(() => findSimilarPasswordGroups(entries), [entries])
  const similarCount = similarGroups.reduce((sum, group) => sum + group.entries.length, 0)
  const [report, setReport] = useState<BreachReport | null>(null)
  const [checking, setChecking] = useState(false)
  const [error, setError] = useState('')
  const [expiryFilter, setExpiryFilter] = useState<'expired' | 'within-30' | null>(null)
  const entryByKey = useMemo(() => new Map(entries.map(entry => [auditKey(entry.space, entry.id), entry])), [entries])
  const entryFor = (space: SpaceKind, id: string) => entryByKey.get(auditKey(space, id))!
  const visible = (entry: VaultEntry, kinds: readonly AuditKind[]) => !kinds.every(kind => isAuditIgnored(entry, kind))
  const visibleRows = rows.filter(row => visible(entryFor(row.space, row.id), passwordKinds(row)))
  const visibleExpired = expired.filter(row => visible(entryFor(row.space, row.id), ['old']))
  const visibleEntryExpiriesBeforeFilter = dateAudit.rows.filter(row => visible(entryFor(row.space, row.id), ['expiry']))
  const visibleUnreadableExpiries = dateAudit.unreadable.filter(row => visible(entryFor(row.space, row.id), ['expiry']))
  const visibleSiteBreaches = breachRows.filter(row => visible(entryFor(row.space, row.id), ['site-breach']))
  const visibleTwoFactor = tfaRows.filter(row => visible(entryFor(row.space, row.id), ['two-factor']))
  const visibleHttp = httpRows.filter(row => visible(entryFor(row.space, row.id), ['http']))
  const breachedRows = rowsStillThere(report?.breached, entries)
  const visibleBreached = breachedRows.filter(row => visible(entryFor(row.space, row.id), ['breached']))
  const duplicateEntries = entries.filter(entry => !isAuditIgnored(entry, 'duplicate'))
  const ignoredEntries = entries.filter(entry => auditIgnoredKinds(entry).length)
  const issues = [
    ...rows.map(row => ({ space: row.space, id: row.id, kinds: passwordKinds(row) })),
    ...expired.map(row => ({ space: row.space, id: row.id, kinds: ['old'] as const })),
    ...dateAudit.rows.map(row => ({ space: row.space, id: row.id, kinds: ['expiry'] as const })),
    ...breachRows.map(row => ({ space: row.space, id: row.id, kinds: ['site-breach'] as const })),
    ...tfaRows.map(row => ({ space: row.space, id: row.id, kinds: ['two-factor'] as const })),
    ...breachedRows.map(row => ({ space: row.space, id: row.id, kinds: ['breached'] as const })),
    ...httpRows.map(row => ({ space: row.space, id: row.id, kinds: ['http'] as const })),
    ...duplicateGroups.flatMap(group => group.entries.map(entry => ({ space: entry.space, id: entry.id, kinds: ['duplicate'] as const }))),
  ]
  const safety = buildVaultSafetyScore(entries, issues)
  const safetyLabels = {
    [tKey('よい')]: t('良好'),
    [tKey('気をつける')]: t('注意'),
    [tKey('直す')]: t('要対応'),
  }
  const expiredEntryCount = visibleEntryExpiriesBeforeFilter.filter(row => row.state === 'expired').length
  const reused = visibleRows.filter(row => row.reuseCount && visible(entryFor(row.space, row.id), ['reused'])).length
  const weak = visibleRows.filter(row => row.strength === 'weak' && visible(entryFor(row.space, row.id), ['weak'])).length
  const auditOverview = [
    {
      count: breachList ? visibleSiteBreaches.length : null,
      label: breachList ? t('流出 {count}件', { count: visibleSiteBreaches.length }) : t('流出 未確認'),
      section: siteBreaches ? 'site-breach-title' : 'breach-title',
    },
    { count: expiredEntryCount, label: t('期限切れ {count}件', { count: expiredEntryCount }), section: 'general-entry-expiry-title' },
    { count: reused, label: t('使い回し {count}件', { count: reused }), section: 'password-audit-title' },
    { count: weak, label: t('弱いパスワード {count}件', { count: weak }), section: 'password-audit-title' },
  ]
  const jumpToAuditSection = (id: string) => {
    const heading = auditDialog.current?.querySelector<HTMLElement>(`#${id}`)
    const section = heading?.closest('details')
    if (section) section.open = true
    heading?.focus({ preventScroll: true })
    heading?.scrollIntoView({ block: 'start' })
  }
  // Field dates are flagged from their own notice (90 days by default); this count keeps to its 30-day label.
  const upcomingEntryCount = visibleEntryExpiriesBeforeFilter.filter(row => row.state !== 'expired' && row.daysLeft <= 30).length
  const visibleEntryExpiries = expiryFilter === 'expired' ? visibleEntryExpiriesBeforeFilter.filter(row => row.state === 'expired')
    : expiryFilter === 'within-30' ? visibleEntryExpiriesBeforeFilter.filter(row => row.state !== 'expired' && row.daysLeft <= 30) : visibleEntryExpiriesBeforeFilter
  // React may not re-render between two quick presses, so the disabled button alone does not stop a second run.
  const running = useRef(false)
  async function runBreachCheck() {
    if (running.current) return
    running.current = true
    setChecking(true)
    setError('')
    try {
      const next = await checkPasswordBreaches(entries)
      if (next.checked === 0 && next.failed > 0) setError(t('照合できませんでした。回線を確かめて、もう一度押してください。'))
      else setReport(next)
    } catch {
      setError(t('照合できませんでした。もう一度押してください。'))
    } finally {
      running.current = false
      setChecking(false)
    }
  }
  async function restoreIgnoredEntry(entry: VaultEntry, kinds: AuditKind[]) {
    if (!onAuditIgnore) return
    const duplicateGroup = kinds.includes('duplicate')
      ? duplicateGroups.find(group => group.entries.some(candidate => candidate.space === entry.space && candidate.id === entry.id))
      : undefined
    for (const target of duplicateGroup?.entries ?? [entry]) {
      const targetKinds = target.auditIgnore?.kinds ?? kinds
      await onAuditIgnore(target, [...targetKinds], false)
    }
  }
  const auditSections = [
    siteBreaches && <AuditSection key="site-breach" className="site-breach" id="site-breach-title" title={t('サイトの流出')} clear={Boolean(breachList && !siteBreaches.failed && !siteBreaches.fetching && !visibleSiteBreaches.length)} aria-live="polite">
      {breachList ? <div className={visibleSiteBreaches.length ? 'breach-result danger' : 'breach-result clear'} role="status">
        <strong>{visibleSiteBreaches.length ? t('流出が報じられたサイトのログインが{visibleSiteBreachesCount}件あります', { visibleSiteBreachesCount: visibleSiteBreaches.length }) : t('流出が報じられたサイトのログインはありません')}</strong>
        <small>{t('Have I Been Pwned の公開の一覧（{toLocaleString}件・{toLocaleString2} に取得）と端末の中で照らしました。金庫のサイトは外へ送りません。', { toLocaleString: breachList.breaches.length.toLocaleString(getFormatLocale()), toLocaleString2: new Date(breachList.fetchedAt).toLocaleString(getFormatLocale()) })}{sentenceGap()}{listAuto ? t('1日1回、自動で取り直します。') : t('自動で取るのは止めています。')}</small>
      </div> : <p><strong>{t('流出の一覧：')}{siteBreaches.fetching ? t('取得しています…') : t('未取得')}</strong><br />{t('解錠のあと、Have I Been Pwned の公開の流出の一覧を丸ごと取り、金庫のサイトと端末の中で照らします。金庫のサイトは外へ送りません。')}</p>}
      {siteBreaches.failed && <p className="breach-error" role="alert">{t('流出の一覧を取れませんでした。回線を確かめて、もう一度取ってください。')}</p>}
      {visibleSiteBreaches.length > 0 && <ul>{visibleSiteBreaches.map(row => <AuditListItem key={auditKey(row.space, row.id)} entry={entryFor(row.space, row.id)} path={row.path}
        detail={t('{join} — IDとパスワードを変えてください', { join: row.breaches.map(hit => t('{title}（{breachDate}）', { title: hit.title, breachDate: hit.breachDate })).join(t('・')) })} kinds={['site-breach']}
        canWriteShared={canMergeShared} onOpen={() => onOpenEntry(row.space, row.id)} onIgnore={onAuditIgnore} />)}</ul>}
      <button type="button" className="secondary" disabled={siteBreaches.fetching} onClick={siteBreaches.refresh}>
        {siteBreaches.fetching ? <><LoaderCircle size={16} aria-hidden="true" />{t('取得しています…')}</> : t('今すぐ取り直す')}
      </button>
    </AuditSection>,
    <AuditSection key="item-expiry-audit" className="item-expiry-audit general-entry-expiry" id="general-entry-expiry-title" title={t('項目ごとの有効期限')} clear={!visibleEntryExpiriesBeforeFilter.length && !visibleUnreadableExpiries.length}>
      <div className={visibleEntryExpiriesBeforeFilter.some(row => row.state === 'expired') ? 'breach-result danger'
        : visibleEntryExpiriesBeforeFilter.length ? 'breach-result warning' : 'breach-result clear'} role="status">
        <strong>{visibleEntryExpiriesBeforeFilter.length ? t('有効期限が切れた・近いものが{visibleEntryExpiriesBeforeFilterCount}件あります', { visibleEntryExpiriesBeforeFilterCount: visibleEntryExpiriesBeforeFilter.length }) : t('有効期限が近いものはありません')}</strong>
        <small>{t('項目の有効期限は30日前から、カード・身分証・ライセンスの期限は既定で90日前から知らせます（詳細の画面で早められます）。カードは月の終わりまで有効と数えます。')}</small>
      </div>
      <div className="entry-expiry-filters" role="group" aria-label={t('有効期限で絞る')}>
        <button type="button" aria-pressed={expiryFilter === 'expired'}
          onClick={() => setExpiryFilter(current => current === 'expired' ? null : 'expired')}>{t('期限切れ {expiredEntryCount}件', { expiredEntryCount })}</button>
        <button type="button" aria-pressed={expiryFilter === 'within-30'}
          onClick={() => setExpiryFilter(current => current === 'within-30' ? null : 'within-30')}>{t('30日以内 {upcomingEntryCount}件', { upcomingEntryCount })}</button>
      </div>
      {visibleEntryExpiries.length > 0 ? <ul>{visibleEntryExpiries.map(row => <AuditListItem key={`${auditKey(row.space, row.id)}:${row.source}`} entry={entryFor(row.space, row.id)} path={row.path}
        detail={<>{t('{label}・{replace}まで・', { label: t(row.label), replace: shownDay(row.expiresOn) })}{row.state === 'expired'
          ? t('{value}日前に期限切れ — 更新してください', { value: -row.daysLeft }) : row.daysLeft === 0 ? t('今日まで') : t('あと{daysLeft}日', { daysLeft: row.daysLeft })}</>} kinds={['expiry']}
        canWriteShared={canMergeShared} onOpen={() => onOpenEntry(row.space, row.id)} onIgnore={onAuditIgnore} />)}</ul>
        : <p>{expiryFilter ? t('この期限に当てはまる項目はありません。') : t('期限が切れた・近い項目はありません。')}</p>}
      {visibleUnreadableExpiries.length > 0 && <>
        <p>{t('日付として読めない期限が{count}件あります。切れているかどうかを数えていません。詳細の画面で日付を書き直してください。', { count: visibleUnreadableExpiries.length })}</p>
        <ul>{visibleUnreadableExpiries.map(row => <AuditListItem key={`${auditKey(row.space, row.id)}:${row.source}:unreadable`} entry={entryFor(row.space, row.id)} path={row.path}
          detail={t('{label}「{raw}」', { label: t(row.label), raw: row.raw })} kinds={['expiry']}
          canWriteShared={canMergeShared} onOpen={() => onOpenEntry(row.space, row.id)} onIgnore={onAuditIgnore} />)}</ul>
      </>}
    </AuditSection>,
    <AuditSection key="password-age" className="password-age" id="password-age-title" title={t('更新の期限')} clear={!visibleExpired.length}>
      <div className={visibleExpired.length ? 'breach-result danger' : 'breach-result clear'} role="status">
        <strong>{visibleExpired.length ? t('更新期限を過ぎたパスワードが{visibleExpiredCount}件あります', { visibleExpiredCount: visibleExpired.length }) : t('更新期限を過ぎたパスワードはありません')}</strong>
        <small>{t('期限は最後に変えた日から{DEFAULT_PASSWORD_MAX_AGE_DAYS}日（既定）。項目ごとに詳細の画面で変えられます。', { DEFAULT_PASSWORD_MAX_AGE_DAYS })}</small>
      </div>
      {visibleExpired.length > 0 && <ul>{visibleExpired.map(row => <AuditListItem key={auditKey(row.space, row.id)} entry={entryFor(row.space, row.id)} path={row.path}
        detail={t('{value} {formatDay}・期限を{daysOver}日過ぎています — 変更してください', { value: row.recorded ? t('最後に変えた日') : t('最終更新日'), formatDay: formatDay(row.changedAt), daysOver: row.daysOver })} kinds={['old']}
        canWriteShared={canMergeShared} onOpen={() => onOpenEntry(row.space, row.id)} onIgnore={onAuditIgnore} />)}</ul>}
    </AuditSection>,
    twoFactor && <AuditSection key="two-factor" className="two-factor" id="two-factor-title" title={t('二段階認証')} clear={Boolean(tfaList && !twoFactor.failed && !twoFactor.fetching && !visibleTwoFactor.length)} aria-live="polite">
      {tfaList ? <div className={visibleTwoFactor.length ? 'breach-result warning' : 'breach-result clear'} role="status">
        <strong>{visibleTwoFactor.length ? t('二段階認証を設定できるログインが{visibleTwoFactorCount}件あります', { visibleTwoFactorCount: visibleTwoFactor.length }) : t('二段階認証を設定できるのに使っていないログインはありません')}</strong>
        <small>{t('2fa.directory の公開の一覧（{toLocaleString}件・{toLocaleString2} に取得）と端末の中で照らしました。認証アプリに対応したサイトで、ワンタイムパスワードの欄が無いログインを挙げます。SMS などで設定済みなら気にしなくて構いません。', { toLocaleString: tfaList.sites.length.toLocaleString(getFormatLocale()), toLocaleString2: new Date(tfaList.fetchedAt).toLocaleString(getFormatLocale()) })}</small>
      </div> : <p><strong>{t('二段階認証の一覧：')}{twoFactor.fetching ? t('取得しています…') : t('未取得')}</strong><br />{t('解錠のあと、2fa.directory の公開の一覧を丸ごと取り、金庫のサイトと端末の中で照らします。金庫のサイトは外へ送りません。')}</p>}
      {twoFactor.failed && <p className="breach-error" role="alert">{t('二段階認証の一覧を取れませんでした。回線を確かめて、もう一度取ってください。')}</p>}
      {visibleTwoFactor.length > 0 && <ul>{visibleTwoFactor.map(row => <AuditListItem key={auditKey(row.space, row.id)} entry={entryFor(row.space, row.id)} path={row.path}
        detail={t('{name} は認証アプリに対応 — 設定してワンタイムパスワードを保存してください', { name: row.site.name })} kinds={['two-factor']}
        canWriteShared={canMergeShared} onOpen={() => onOpenEntry(row.space, row.id)} onIgnore={onAuditIgnore} />)}</ul>}
      <button type="button" className="secondary" disabled={twoFactor.fetching} onClick={twoFactor.refresh}>
        {twoFactor.fetching ? <><LoaderCircle size={16} aria-hidden="true" />{t('取得しています…')}</> : t('今すぐ取り直す')}
      </button>
    </AuditSection>,
    <AuditSection key="unsecured-sites" className="unsecured-sites" id="unsecured-sites-title" title={t('暗号化されていないサイト')} clear={!visibleHttp.length}>
      <div className={visibleHttp.length ? 'breach-result warning' : 'breach-result clear'} role="status">
        <strong>{visibleHttp.length ? t('http:// のままのログインが{visibleHttpCount}件あります', { visibleHttpCount: visibleHttp.length }) : t('http:// のままのログインはありません')}</strong>
        <small>{t('http のサイトでは、入力した ID とパスワードが暗号化されずに送られます。保存した URL を見るだけで、サイトへは問い合わせません。社内の機器（localhost・プライベートの IP など）は除きます。')}</small>
      </div>
      {visibleHttp.length > 0 && <ul>{visibleHttp.map(row => <AuditListItem key={auditKey(row.space, row.id)} entry={entryFor(row.space, row.id)} path={row.path}
        detail={row.urls.join(t('・'))} kinds={['http']} canWriteShared={canMergeShared} onOpen={() => onOpenEntry(row.space, row.id)}
        onIgnore={onAuditIgnore} onUpgradeHttps={onUpgradeHttps} />)}</ul>}
    </AuditSection>,
    <AuditSection key="password-audit" className="password-audit" id="password-audit-title" title={t('パスワードの確認')} clear={!visibleRows.length}>
      {visibleRows.length ? <ul>{visibleRows.map(row => <AuditListItem key={auditKey(row.space, row.id)} entry={entryFor(row.space, row.id)} path={row.path}
        detail={[
            row.strength === 'weak' ? t('弱いパスワード') : row.strength === 'empty' ? t('パスワード未登録') : '',
            row.reuseCount ? t('ほか{reuseCount}件で使い回し', { reuseCount: row.reuseCount }) : '',
          ].filter(Boolean).join(t('・'))} kinds={passwordKinds(row)} canWriteShared={canMergeShared}
        onOpen={() => onOpenEntry(row.space, row.id)} onIgnore={onAuditIgnore} />)}</ul>
        : <p>{t('弱いパスワード、未登録、使い回しに該当する項目はありません。')}</p>}
    </AuditSection>,
    <AuditSection key="similar-passwords" className="similar-passwords" id="similar-passwords-title" title={t('似たパスワード')} clear={!similarCount}>
      <div className={similarCount ? 'breach-result warning' : 'breach-result clear'} role="status">
        <strong>{similarCount ? t('似たパスワードのログインが{count}件あります', { count: similarCount }) : t('似たパスワードのログインはありません')}</strong>
        <small>{t('大文字小文字や、前後の数字・記号だけを替えた物、1〜3 字だけ違う物を挙げます。1 つが漏れると残りも当てられやすいので、別々のパスワードにしてください。完全に同じ物は「パスワードの確認」の使い回しに出ます。')}</small>
      </div>
      {similarCount > 0 && <ul>{similarGroups.flatMap(group => group.entries.map(member => <AuditListItem key={auditKey(member.space, member.id)}
        entry={entryFor(member.space, member.id)} path={member.path}
        detail={t('{titles}と似ています', { titles: group.entries.filter(other => other !== member).map(other => other.title).join(t('・')) })} kinds={['similar']}
        canWriteShared={canMergeShared} onOpen={() => onOpenEntry(member.space, member.id)} onIgnore={onAuditIgnore} />))}</ul>}
    </AuditSection>,
  ]
  return <>
    {!auditOnly && <dialog ref={dialog} className="modal security-settings-dialog" role="dialog" aria-labelledby="security-title"
    onCancel={event => { event.preventDefault(); onClose() }}>
    <div className="modal-header"><h2 id="security-title">{t('設定')}</h2><button type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    <div className="settings-layout">
      <nav className="settings-section-nav" aria-label={t('設定の区分')}>
        {SETTINGS_SECTIONS.map(([id, label]) => <button key={id} type="button" className="secondary"
          aria-current={section === id ? 'true' : undefined} aria-controls={`settings-section-${id}`} onClick={() => selectSection(id)}>{t(label)}</button>)}
      </nav>
      <select className="settings-section-select" aria-label={t('設定の区分')} value={section}
        onChange={event => { const choice = SETTINGS_SECTIONS.find(([id]) => id === event.target.value); if (choice) selectSection(choice[0]) }}>
        {SETTINGS_SECTIONS.map(([id, label]) => <option key={id} value={id}>{t(label)}</option>)}
      </select>
      <div className="settings-content" ref={content}>
        <section id="settings-section-unlock" aria-labelledby="settings-title-unlock" hidden={section !== 'unlock'}>
          <h3 id="settings-title-unlock">{t('開け方と自動ロック')}</h3>
          {onOpenUnlockKeyChange && <section className="unlock-key-settings" aria-labelledby="unlock-key-settings-title"><h3 id="unlock-key-settings-title">{t('金庫を開く鍵')}</h3><p>{t('金庫パスフレーズを変更できます。同期を設定していない金庫では、中身を暗号化する鍵も更新します。')}</p><button type="button" className="secondary wide" onClick={onOpenUnlockKeyChange}><KeyRound />{t('金庫パスフレーズと key ファイルを変える')}</button></section>}
          <h3>{t('自動ロック')}</h3>
          <div className="safety-callout"><Clock3 /><p><strong>{t('操作がないと金庫をロックします')}</strong>{t('設定はこの端末だけに保存されます。ロック時には、金庫を開く鍵をメモリから消去します。')}</p></div>
          <fieldset className="auto-lock-options"><legend>{t('操作がない時間')}</legend>{AUTO_LOCK_OPTIONS.map((minutes) => <label key={minutes}><input type="radio" name="auto-lock" checked={value === minutes} onChange={() => onChange(minutes)} /><span>{t('{minutes}分', { minutes })}</span>{minutes === 5 && <small>{t('既定')}</small>}</label>)}</fieldset>
          {signingTime && <fieldset className="auto-lock-options">
            <legend>{t('アプリの署名を続ける時間')}</legend>
            {SIGNING_HOUR_OPTIONS.map(hours => <label key={hours}>
              <input type="radio" name="signing-hours" checked={signingTime.hours === hours} onChange={() => signingTime.change(hours)} />
              <span>{t('{hours}時間', { hours })}</span>{hours === DEFAULT_SIGNING_HOURS && <small>{t('既定')}</small>}
            </label>)}
            <small>{t('次に金庫を開けた時から適用します。')}</small>
            <small>{t('PC のロック・スリープ・復帰では、金庫の設定にかかわらず署名を停止します。')}</small>
          </fieldset>}
          {onLockWithComputerChange && <label className="lock-with-computer"><input type="checkbox" checked={lockWithComputer} aria-describedby="lock-with-computer-help" onChange={event => onLockWithComputerChange(event.target.checked)} /><span><strong>{t('PC のロック時とスリープ時に金庫をロックする')}</strong><small id="lock-with-computer-help">{t('Windows の画面ロックや、スリープ・休止の開始通知を受けると金庫をロックします。復帰の検知でもロックします。この端末だけの設定です。')}</small></span></label>}
          {onClipboardClearChange && <label className="clipboard-clear-setting"><span><strong>{t('写したパスワードをクリップボードから消すまで')}</strong><small id="clipboard-clear-help">{t('パスワード・確認コードなどの秘密を写した後、この時間で消します。「消さない」でも金庫をロックすると消します。設定は暗号化した個人の金庫に保存します。')}</small></span>
            <select aria-label={t('クリップボードを消すまでの時間')} aria-describedby="clipboard-clear-help" value={String(clipboardClear)}
              onChange={event => onClipboardClearChange(CLIPBOARD_CLEAR_CHOICES.find(choice => String(choice) === event.target.value) ?? clipboardClear)}>
              {CLIPBOARD_CLEAR_CHOICES.map(choice => <option key={choice} value={String(choice)}>{`${clipboardClearLabel(choice)}${choice === DEFAULT_CLIPBOARD_CLEAR ? t('（既定）') : ''}`}</option>)}
            </select></label>}
          {desktopControls && <DesktopSecuritySettings windowsHello={windowsHello} />}
          {securityKeySetting}
          {myNumberCardSetting}
          {companySigningSetting}
          {onWindowsPasskeyRequest && <section className="windows-passkey-setting" aria-labelledby="windows-passkey-setting-title">
            <h3 id="windows-passkey-setting-title">{t('Windows のパスキー')}</h3>
            <p>{t('ブラウザやアプリが Windows にパスキーを聞いた時に、KagiHub を選べるようにします。この端末だけの設定です。')}</p>
            <button type="button" className="secondary" aria-label={t('Windows のパスキーの設定を開く')} onClick={onWindowsPasskeyRequest}>{t('Windows のパスキー')}</button>
          </section>}
        </section>
        <section id="settings-section-recovery" aria-labelledby="settings-title-recovery" hidden={section !== 'recovery'}>
          <h3 id="settings-title-recovery">{t('もしもの備え')}</h3>
          {onEmergencyKitRequest && <section className="emergency-kit-setting" aria-labelledby="emergency-kit-title">
            <h3 id="emergency-kit-title">{t('緊急キット')}</h3>
            <p>{t('新しい端末で開くとき・パスフレーズを忘れたときの手順と、この金庫の開き方を A4 の 1 枚にまとめます。金庫パスフレーズは印刷後に手で書きます。')}</p>
            <button type="button" className="secondary" onClick={onEmergencyKitRequest}>{t('緊急キットを作る')}</button>
          </section>}
          {onEmergencyAccessRequest && <section className="emergency-access-setting" aria-labelledby="emergency-access-title">
            <h3 id="emergency-access-title">{emergencyAccess ? t('緊急用アクセスコード（あり）') : t('緊急用アクセスコード（なし）')}</h3>
            <p>{t('信頼する人に預ける合鍵です。コードだけで、この端末の金庫が開きます（key ファイルは要りません）。作る時に金庫パスフレーズを確かめ、コードは作った時に 1 回だけ見せます。使われると、開いた画面に知らせが出て、ここに日時が残ります。')}</p>
            {emergencyAccess && <p className={emergencyAccess.lastUsedAt ? 'breach-result danger' : 'breach-result clear'} role="status">
              <strong>{emergencyAccess.lastUsedAt ? t('最後に使われた日時：{toLocaleString}', { toLocaleString: new Date(emergencyAccess.lastUsedAt).toLocaleString(getFormatLocale()) }) : t('まだ使われていません')}</strong>
              <small>{t('作った日時：{toLocaleString}', { toLocaleString: new Date(emergencyAccess.createdAt).toLocaleString(getFormatLocale()) })}</small></p>}
            <button type="button" className="secondary" onClick={onEmergencyAccessRequest}>{emergencyAccess ? t('緊急用アクセスコードを作り直す') : t('緊急用アクセスコードを作る')}</button>
            {emergencyAccess && onEmergencyAccessRevoke && <button type="button" className="secondary" onClick={onEmergencyAccessRevoke}>{t('緊急用アクセスコードを取り消す')}</button>}
          </section>}
          {autoBackupSettings}
          {onActivityLogRequest && <section className="activity-log-setting" aria-labelledby="activity-log-setting-title">
            <h3 id="activity-log-setting-title">{t('操作の記録')}</h3>
            <p>{t('いつ・どの項目に・何をしたか（作る・直す・削除・コピー・書き出し・解錠など）を見られます。値は記録しません。記録はあなたの個人の金庫に暗号化して残り、共有の金庫の人には見えません。')}</p>
            <button type="button" className="secondary" onClick={onActivityLogRequest}>{t('操作の記録を見る')}</button>
          </section>}
          {desktopControls && signingTime && <SigningAuditSettings />}
        </section>
        <section id="settings-section-audit" aria-labelledby="settings-title-audit" hidden={section !== 'audit'}>
          <h3 id="settings-title-audit">{t('点検と知らせ')}</h3>
          <button type="button" className="vault-safety-score" onClick={openAudit}
            aria-labelledby="vault-safety-score-action vault-safety-score-value" aria-describedby="vault-safety-score-help">
            <span className="vault-safety-score-heading">
              <span>{t('金庫の安全の点数')}</span>
              <strong id="vault-safety-score-value">{t('{score}点・{rating}', { score: safety.score, rating: safetyLabels[safety.label] })}</strong>
            </span>
            <span id="vault-safety-score-help">{t('問題がないログインの割合です。外した項目は分母に含めません。暗号化されていないサイトだけの項目は半分に数えます。')}</span>
            <span id="vault-safety-score-action">{t('金庫の点検を開く')}<ChevronRight size={16} aria-hidden="true" /></span>
          </button>
          {onListAutoChange && <section className="public-lists" aria-labelledby="public-lists-title">
            <h3 id="public-lists-title">{t('公開の一覧')}</h3>
            <label><input type="checkbox" checked={listAuto} onChange={event => onListAutoChange(event.target.checked)} /><span><strong>{t('流出と二段階認証の一覧を、解錠のあと 1 日 1 回自動で取る')}</strong><small>{t('取りに行くのは公開の一覧そのものだけで、金庫のサイトは送りません。切っても、下の「今すぐ取り直す」で手で取れます。この端末だけの設定です。')}</small></span></label>
            {onBreachAlertChange && <label><input type="checkbox" checked={breachAlert} aria-describedby="breach-alert-help" onChange={event => onBreachAlertChange(event.target.checked)} /><span><strong>{t('流出を見つけたら、すぐに窓で知らせて変更を促す')}</strong><small id="breach-alert-help">{t('金庫のサイトが流出の一覧に載ったら、解錠中にその場で窓を出し、ID とパスワードの変更へ進めます。「あとで」を押しても、変えるまで解錠のたびに知らせます。この端末だけの設定です。')}</small></span></label>}
          </section>}
        </section>
        <section id="settings-section-entries" aria-labelledby="settings-title-entries" hidden={section !== 'entries'}>
          <h3 id="settings-title-entries">{t('項目の扱い')}</h3>
          {entryHistory && <EntryHistoryLimitSettings control={entryHistory} />}
          {spaceProfileSettings}
          {shareRelaySetting}
          {equivalentDomainsSetting}
        </section>
        <section id="settings-section-display" aria-labelledby="settings-title-display" hidden={section !== 'display'}>
          <h3 id="settings-title-display">{t('表示')}</h3>
          <section className="language-setting" aria-labelledby="language-setting-title">
            <h3 id="language-setting-title">{t('言語')}</h3>
            <label><select aria-label={t('言語')} value={locale} onChange={event => { if (isLocale(event.target.value)) chooseLocale(event.target.value) }}>
              {LANGUAGES.map(language => <option key={language.value} value={language.value} lang={language.value}>{language.label}</option>)}
            </select><small>{t('この端末だけの設定です。')}</small></label>
          </section>
          <CaptureProtectionSettings />
          {onTravelModeRequest && <section className="travel-mode-setting" aria-labelledby="travel-mode-title">
            <h3 id="travel-mode-title">{t('旅行モード')}{travelMode ? t('（入）') : t('（切）')}</h3>
            <p>{t('入の間は、フォルダーの編集で「旅行に持っていく」に印を付けたフォルダーだけをこの端末に出します。入・切のたびに金庫パスフレーズを確かめます。設定はこの端末だけのものです。')}</p>
            <button type="button" className="secondary" onClick={onTravelModeRequest}>{travelMode ? t('旅行モードを切にする') : t('旅行モードを入にする')}</button>
          </section>}
        </section>
        <section id="settings-section-connections" aria-labelledby="settings-title-connections" hidden={section !== 'connections'}>
          <h3 id="settings-title-connections">{t('つなぐ先')}</h3>
          <div className="action-menu-list settings-connection-actions">
            {onOpenSync && <button type="button" onClick={onOpenSync}>
              <Cloud aria-hidden="true" /><span><strong>{t('同期設定')}</strong><small>{t('同期先と接続の状態を確認する')}</small></span><ChevronRight aria-hidden="true" />
            </button>}
            {staffDevices && <button type="button" onClick={() => { dialog.current?.close(); staffDevices.onOpen() }}>
              <Users aria-hidden="true" /><span><strong>{staffDevices.label}</strong><small>{staffDevices.description}</small></span><ChevronRight aria-hidden="true" />
            </button>}
            {onOpenCodeWorks && <button type="button" onClick={onOpenCodeWorks}>
              <Settings aria-hidden="true" /><span><strong>{t('連絡用サーバーの設定')}</strong><small>{t('連絡用サーバーとの接続を管理する')}</small></span><ChevronRight aria-hidden="true" />
            </button>}
          </div>
        </section>
        <section id="settings-section-about" aria-labelledby="settings-title-about" hidden={section !== 'about'}>
          <h3 id="settings-title-about">{t('このアプリについて')}</h3>
          <AboutKagiHub />
          <ReleaseNoticeSettings />
        </section>
      </div>
    </div>
    <div className="modal-actions"><button type="button" className="primary" onClick={onClose}>{t('閉じる')}</button></div>
    </dialog>}
    <dialog ref={auditDialog} className="modal vault-audit-dialog" role="dialog" aria-labelledby="vault-audit-title"
      onCancel={event => { event.preventDefault(); event.stopPropagation(); closeAudit() }}>
    <div className="modal-header"><h2 id="vault-audit-title">{t('金庫の点検')}</h2><button type="button" className="icon-button" onClick={closeAudit} aria-label={t('点検を閉じる')}><X /></button></div>
    <nav className="vault-audit-overview" aria-label={t('点検の内訳')}>
      {auditOverview.map(({ count, label, section }) => count === 0
        ? <span className="vault-audit-count-empty" key={label}>{label}</span>
        : <button key={label} type="button" className={count === null ? 'secondary' : 'secondary vault-audit-count-active'}
          onClick={() => jumpToAuditSection(section)}>{label}</button>)}
    </nav>
    {ignoredEntries.length > 0 && <details className="ignored-audit-entries">
      <summary>{t('外した項目 {count}件', { count: ignoredEntries.length })}</summary>
      <ul>{ignoredEntries.map(entry => {
        const canChange = entry.space === 'personal' || canMergeShared
        const kinds = auditIgnoredKinds(entry)
        return <li key={auditKey(entry.space, entry.id)}><span><strong>{entry.title}</strong><small>{kinds.map(kind => t(AUDIT_KIND_LABELS[kind])).join(t('・'))}</small></span>
          <button type="button" className="secondary" disabled={!onAuditIgnore || !canChange}
            aria-label={t('{title}を点検へ戻す', { title: entry.title })} onClick={() => void restoreIgnoredEntry(entry, [...kinds])}>{t('戻す')}</button></li>
      })}</ul>
    </details>}
    <VaultStatistics entries={entries} onSearch={onSearch} onCountDeleted={onCountDeleted} />
    <div className="vault-audit-clear-results">
      {auditSections.filter(section => section && section.props.clear)}
    </div>
    {auditSections.filter(section => section && !section.props.clear)}
    <section className="breach-check" aria-labelledby="breach-title" aria-live="polite">
      <h3 id="breach-title" tabIndex={-1}>{t('漏えいの照合')}</h3>
      {report ? <div className={visibleBreached.length ? 'breach-result danger' : 'breach-result clear'} role="status">
        <strong>{visibleBreached.length
          ? t('{visibleBreachedCount}件のパスワードが漏えいしている可能性があります', { visibleBreachedCount: visibleBreached.length })
          : t('漏えいが見つかったパスワードはありません')}</strong>
        <small>{t('{checked}件を照合・{toLocaleString}', { checked: report.checked, toLocaleString: new Date(report.checkedAt).toLocaleString(getFormatLocale()) })}
          {report.failed ? t('・{failed}件は回線の都合で照合できませんでした', { failed: report.failed }) : ''}</small>
      </div> : <p><strong>{t('漏えい：未確認')}</strong><br />{t('まだ照合していません。押すと、パスワードを端末の中で符号（SHA-1）に変え、その先頭5文字だけを Have I Been Pwned へ送って照合します。パスワードそのものは送りません。')}</p>}
      {error && <p className="breach-error" role="alert">{error}</p>}
      {visibleBreached.length > 0 && <ul>{visibleBreached.map(row => <AuditListItem key={auditKey(row.space, row.id)} entry={entryFor(row.space, row.id)} path={row.path}
        detail={t('漏えいデータに{toLocaleString}回 — 変更してください', { toLocaleString: row.count.toLocaleString(getFormatLocale()) })} kinds={['breached']}
        canWriteShared={canMergeShared} onOpen={() => onOpenEntry(row.space, row.id)} onIgnore={onAuditIgnore} />)}</ul>}
      <button type="button" className="secondary" disabled={checking} onClick={() => void runBreachCheck()}>
        {checking ? <><LoaderCircle size={16} aria-hidden="true" />{t('照合しています…')}</> : report ? t('もう一度照合する') : t('漏えいを照合する')}
      </button>
    </section>
    {emailBreachWatch && onEmailBreachWatchChange && <EmailBreachWatch entries={entries} watch={emailBreachWatch}
      transport={emailBreachTransport} onWatchChange={onEmailBreachWatchChange} onOpenEntry={onOpenEntry} />}
    <DuplicateEntriesAudit entries={duplicateEntries} onMerge={onMergeDuplicate} canMergeShared={canMergeShared}
      onIgnore={onAuditIgnore ? async (targets) => { for (const target of targets) await onAuditIgnore(target, ['duplicate'], true) } : undefined} />
    <div className="modal-actions vault-audit-actions"><button type="button" className="primary" onClick={closeAudit}>{auditOnly ? t('閉じる') : t('設定へ戻る')}</button></div>
    </dialog>
  </>
}
