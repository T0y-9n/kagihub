import { failureText } from './i18n/failureText'
import { openModalDialogs } from './components/dialogKeys'
import { signingApprovalLabel } from './components/SigningAuditSettings'
import { confirmAction } from './core/confirmAction'
import { Archive, ArrowLeftRight, Bot, Cloud, CloudOff, Download, FileKey, KeyRound, LayoutList, LoaderCircle, Lock, Menu, Settings, PlugZap, Printer, Search, Share2, Shield, ShieldCheck, Smartphone, Sparkles, Trash2, UserCheck, UserPlus, Users, UserRound, UserX, WifiOff, X } from 'lucide-react'
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from 'react'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import './App.css'
import { CsvImportDialog } from './components/CsvImportDialog'
import { BulkQuickActions } from './components/BulkQuickActions'
import { PrintItemsDialog } from './components/PrintItemsDialog'
import { isBulkSelectionEscape, quickActionsLabel } from './components/quick_action_state'
import { QuickActionGroup } from './components/QuickActionGroup'
import { KeePassImportDialog } from './components/KeePassImportDialog'
import { SpaceMigrationDialog } from './components/SpaceMigrationDialog'
import { PasswordCaptureInbox } from './components/PasswordCaptureInbox'
import { StandalonePasswordGeneratorDialog } from './components/StandalonePasswordGeneratorDialog'
import { DesktopPasswordCaptureInbox } from './components/DesktopPasswordCaptureInbox'
import { PaneResizers } from './components/PaneResizers'
import { PANE_WIDTHS_KEY, parsePaneWidths, type PaneWidths } from './features/layout/paneWidths'
import { clearDesktopPasswordCaptureKey } from './features/browserExtension/desktopPasswordCaptureInbox'
import { passwordCaptureInboxInstanceKey } from './components/passwordCaptureInboxIdentity'
import { BrowserExtensionDialog } from './components/BrowserExtensionDialog'
import { BackupDialog } from './components/BackupDialog'
import { ExportDialog, ExportQuickAction } from './components/ExportDialog'
import { SshKeyDialog } from './components/SshKeyDialog'
import { SshAgentApprovalDialog, SshAgentDialog } from './components/SshAgentDialog'
import { WindowsPasskeyProviderDialog } from './components/WindowsPasskeyProviderDialog'
import { bulkDeletionNotice, pendingDeletionNotice, planEntriesDeletion, planEntryDeletion } from './features/vault/entryDeletion'
import {
  canMergeDuplicateGroup, duplicateMergeConfirmation, findDuplicateEntryGroups, planDuplicateEntryMerge,
  type DuplicateEntryGroup,
} from './features/vault/duplicateEntries'
import { SiteRotationPanel } from './components/SiteRotationPanel'
import { DetailPane } from './components/DetailPane'
import { EntryHistoryDialog } from './components/EntryHistoryDialog'
import { DevicePairingDialog } from './components/DevicePairingDialog'
import { EntryDialog } from './components/EntryDialog'
import { EntryList } from './components/EntryList'
import { TagManagerDialog } from './components/TagManagerDialog'
import { LockScreen, type PendingRequest } from './components/LockScreen'
import { CodeWorksSettingsDialog } from './components/CodeWorksSettingsDialog'
import { CodeWorksShortcut } from './components/CodeWorksShortcut'
import { SenderErrorBanner } from './components/SenderErrorBanner'
import { BrokerPortBanner } from './components/BrokerPortBanner'
import { useBrokerStatus } from './desktop/brokerStatus'
import { OwnerRecoveryDialog } from './components/OwnerRecoveryDialog'
import { OwnerTransferDialog, ReceiveOwnerTransferDialog } from './components/OwnerTransferDialog'
import { SecuritySettingsDialog } from './components/SecuritySettingsDialog'
import { SpaceProfileSettings } from './components/SpaceProfileSettings'
import { ShareLinkDialog, ShareRelaySetting } from './components/ShareLinkDialog'
import { EquivalentDomainsSetting } from './components/EquivalentDomainsSetting'
import { EMPTY_EQUIVALENT_DOMAIN_SETTINGS, resolveEquivalentDomainGroups, type EquivalentDomainSettings } from './core/equivalentDomains'
import { loadShareRelayUrl, saveShareRelayUrl, shareableFields } from './features/sharing/shareLink'
import { EMPTY_SPACE_PROFILE, type SpaceProfile } from './features/vault/spaceProfile'
import { ChangeUnlockKeyDialog } from './components/ChangeUnlockKeyDialog'
import { QuickAccessHost } from './components/QuickAccessDialog'
import { TravelModeDialog } from './components/TravelModeDialog'
import { EmergencyKitDialog } from './components/EmergencyKitDialog'
import { EmergencyAccessBanner, EmergencyAccessCodeDialog } from './components/EmergencyAccessCodeDialog'
import { SecurityKeySetting } from './components/SecurityKeySetting'
import { MyNumberCardSetting } from './components/MyNumberCardSetting'
import { signAppMessage } from './features/security/appSignature'
import { myNumberCardReader } from './features/security/myNumberCardReaders'
import { myNumberCardDeviceAvailable, readMyNumberCardRecord, unlockWithMyNumberCard } from './features/security/myNumberCardUnlock'
import { phoneCardReader, phoneUnlockCards } from './features/security/phoneCardReader'
import { readSecurityKeyRecord, securityKeyUnlockAvailable, unlockWithSecurityKey } from './features/security/securityKeyUnlock'
import { readTravelMode, travelModeAllowsDialog, travelVisibleEntries } from './features/vault/travelMode'
import { StaffProvisioningDialog } from './components/StaffProvisioningDialog'
import { StaffSuspensionDialog } from './components/StaffSuspensionDialog'
import { UseOnlyReceivedDialog } from './components/UseOnlyReceivedDialog'
import { UseOnlyShareContainer } from './components/UseOnlyShareContainer'
import { collectUseOnlyBrowserItems } from './sync/useOnlyBrowserFill'
import { bindUseOnlyFillOnUnlock, unbindUseOnlyFillOnLock } from './sync/useOnlyFillBind'
import { migrateUseOnlyCatalogsOnUnlock } from './sync/useOnlyShareFlow'
import { SetupScreen } from './components/SetupScreen'
import { VaultTroubleScreen } from './components/VaultTroubleScreen'
import { BootstrapCredentialResultDialog, SyncSettingsDialog } from './components/SyncSettingsDialog'
import { SyncConflictDialog } from './components/SyncConflictDialog'
import { AcceptRestoredServerDialog } from './components/AcceptRestoredServerDialog'
import { TreePane } from './components/TreePane'
import { ReleaseNotice } from './components/ReleaseNotice'
import { VaultSizeBanner } from './components/VaultSizeBanner'
import { UpdatePrompt } from './components/UpdatePrompt'
import { importedRowToDraft, type ImportedBatch } from './features/import/csv'
import type { KeePassSyncApplyResult } from './features/import/keepass-sync'
import { applyGoogleAuthenticatorImportChoices, countGoogleAuthenticatorImportTargets, type GoogleAuthenticatorImportChoice } from './features/import/googleAuthenticatorMigration'
import { ENV_TARGET_WINDOWS_USER, itemFieldValue, kindLabel, withExpiryNotice } from './features/vault/itemKinds'
import { clientCertificateDesktopAvailable, readClientCertificate, removeSessionInstalledCertificates } from './features/vault/clientCertificate'
import { itemTemplateSnapshotForSession, type ItemTemplateRecord } from './features/vault/itemTemplates'
import {
  envComputerName, envErrorText, envRegistration, envVarStatus, osEnvironmentAvailable, planEnvRegister, registeredHere, registerEnvVar,
  unregisterEnvVar, withEnvRegistration, withoutEnvRegistration,
} from './features/vault/osEnvironment'
import { reconcileListSelection, selectionAfterArchiveToggle, selectionAfterDuplicateMerge, selectionAfterListChoice, selectionAfterTreeChoice, updateListSelection, type ListSelectionModifiers, type ListSelectionState, type PaneSelection } from './features/vault/selection'
import { relatedItemOpenView } from './features/vault/relatedItems'
import { applyBulkArchive, applyBulkFavorite, applyBulkOrganize, type BulkActionResult, type BulkOrganizeAction } from './features/vault/bulkActions'
import { filterEntriesBySearch } from './features/vault/entrySearch'
import { parseSearchQuery } from './features/vault/searchQuery'
import { SavedSearchMenu } from './components/SavedSearchMenu'
import type { SavedSearch } from './features/vault/savedSearches'
import { OrganizeDialog } from './components/OrganizeDialog'
import { CategoryDialog } from './components/CategoryDialog'
import { referenceEntries } from './features/vault/categories'
import { canApplyCaptureSpaceSnapshot } from './components/passwordCaptureReview'
import { OS_LOCK_EVENT, OS_SUSPEND_EVENT, readLockWithComputer, respondToOsLock, saveLockWithComputer } from './features/security/osLock'
import { applyVaultWindowLock, autoLockDeferral, createAutoLockActivityClock, readAutoLockMinutes, saveAutoLockMinutes, stopVaultSigning, type AutoLockMinutes } from './features/security/autoLock'
import { DEFAULT_SIGNING_HOURS, readSigningHours, renewSigningUnlock, saveSigningHours, SIGNING_HOUR_MS, signingDeadlineExpired, type SigningUnlock } from './features/security/signingLifetime'
import { draftToEntry, changedWhileEditing, planEntrySave } from './features/vault/entryDraft'
import { duplicateEntry } from './features/vault/entryDuplicate'
import { readEntrySort, saveEntrySort, sortEntries, type EntrySort } from './features/vault/entrySort'
import { entryLastUsedAt, mergeRecentUse, recordRecentUse, type RecentUseMap } from './features/vault/recentUse'
import { collectEntryTags, filterEntriesByTag, normalizeEntryTag, removeEntryTag, renameEntryTag, renamedTagPath, tagPathKey, tagWithin } from './features/vault/entryTags'
import { buildTagTree, findTagNode } from './features/vault/tagTree'
import { EMPTY_TAG_COLORS, removeTagColor, renameTagColors, setTagColor, tagColorOf, tagColorsSettings, type TagColors } from './features/vault/tagColors'
import { activeVaultEntries, buildTree, displayPath, getEntryPath, type AuditKind, type EntryAttachment, type EntryDraft, type SpaceKind, type VaultEntry, type ViewMode } from './features/vault/types'

import { getBrowserExtensionId, handoffWaitingCount, lockBrowserExtension, pullFillUses, pullPairedApps, revokePairedApp, sendUseOnlyCatalog, setExtensionEquivalentDomains, syncBrowserExtension, type PairedApp } from './integrations/browserExtension'
import { persistExtensionQueue, pullExtensionQueue } from './integrations/extensionQueue'
import { withPulledEntries } from './storage/pulledEntries'
import { SaveTurns } from './storage/saveTurns'
import { applyExtensionRecords, revokeAppGrant, EMPTY_APP_ACCESS, type AppAccessState } from './features/appGrants/appGrants'
import { applySavedAppAccess } from './features/appGrants/appAccessSave'
import { installHostPinHeads, type InstallHostPin } from './features/appGrants/installHostPins'
import { serviceDesktopVaultSessionRequests } from './features/browserExtension/desktopVaultSession'
import { importDesktopSigningKey } from '../extension/desktop-trust.js'
import { loadOrCreateDeviceIdentity } from './core/deviceIdentity'
import { AppDeliveryHistoryDialog } from './components/AppDeliveryHistoryDialog'
import { AppHandoffSelectionDialog } from './components/AppHandoffSelectionDialog'
import { noticeDuration, VaultStatusNotice } from './components/VaultStatusNotice'
import { SshProbeApprovalDialog } from './components/SshProbeApprovalDialog'
import { AppPairingApprovalDialog } from './components/AppPairingApprovalDialog'
import { reportVaultHolder, VAULT_HOLDER_REPORT_MS } from './integrations/desktopVaultHolder'
import { decideDesktopAppPairing, pendingDesktopAppPairings, type PendingAppPairing } from './integrations/desktopAppPairing'
import { PasskeyRequestDialog } from './components/PasskeyRequestDialog'
import { notePasskeyFailure, passkeyFailureMessage, type PasskeyFailure } from './features/passkeys/passkeyFailure'
import { startDesktopAppHandoffPump, type AppHandoffSelection, type DesktopAppHandoffPump } from './integrations/desktopAppHandoff'
import {
  decideDesktopProbe, pendingDesktopProbe, registeredEnvProbeValue, registeredHttpsProbeEntry, registeredHttpsProbeToken,
  registeredSshProbeEntry, registeredSshProbePassphrase, type DesktopProbeApproval,
} from './integrations/desktopSshProbe'
import { markStartup, reportStartupTiming } from './desktop/startupTiming'
import { clearLocalGeneratedPasswordHistory, countLocalEntryHistoryOverLimit, createLocalVault, readLocalEntryHistoryLimit, saveLocalEntryHistoryLimit, trimLocalEntryHistory, purgeLocalDeletedEntry, purgeSpaceHistory, readLocalAppAccess, readLocalAttachment, readLocalAttachmentPool,
  readLocalEmailAliasBase, readLocalEntryHistory, readLocalGeneratedPasswordHistory, readLocalSavedSearches, saveLocalSavedSearches, readLocalRecentUse, recordLocalEntryUses, readLocalTagColors, saveLocalTagColors, readLocalItemTemplateRecords, readLocalRecentlyDeleted, readLocalTrashRetention, saveLocalTrashRetention, readLocalClipboardClearSeconds, saveLocalClipboardClearSeconds, readLocalEquivalentDomains, saveLocalEquivalentDomains, readLocalEmailBreachWatch, saveLocalEmailBreachWatch, readLocalSpaceProfile, saveLocalImport, saveLocalSpaceProfile, recordLocalGeneratedPassword, removeLocalGeneratedPasswordHistory,
  readLocalActivityLog, clearLocalActivityLog, flushLocalActivity, isLocalSaveInFlight,
  ensureLocalDesktopSigningKey, readLocalDesktopSigningKey,
  readLocalTrustedExtensionKeys, readLocalVaultUnlockTarget, rememberLocalTrustedExtensionKey,
  ensureLocalInstallClientKey, readLocalInstallClientKey,
  clearVaultSession, deriveVerifiedLocalUserKek, restoreLocalDeletedEntry, restoreLocalEntryVersion, saveLocalEmailAliasBase, saveLocalEntry, saveLocalItemTemplateRecords, saveLocalKeePassSync, saveLocalVault, unlockLocalVault, unlockLocalVaultWithUserKek, readStoredVaultState,
  type LocalVaultUnlockTarget, type VaultSession } from './storage/vaultPersistence'
import {
  ATTACHMENT_MAX_FILE_BYTES, ATTACHMENT_MAX_SPACE_BYTES, assertSpaceRoom, attachmentPoolBytes, createAttachment, formatAttachmentSize,
  type AttachmentBlob,
} from './features/vault/attachments'
import { downloadAttachment } from './features/vault/attachmentDownload'
import { CUSTOM_ICON_MAX_SOURCE_BYTES, customIconDataUrl, customIconFromPickedFile } from './features/vault/customIcons'
import { CustomIconContext, customIconKey } from './components/customIconContext'
import type { VaultEntryVersion } from './core/types'
import type { EntryHistoryLimit } from './core/entryHistoryLimit'
import type { EntryHistoryLimitControl } from './components/EntryHistoryLimitSettings'
import { discardStaleUnlockKeyChangeStages, indexedDbEncryptedVaultStore, LocalVaultWriteConflict, watchSavedVaultBackups } from './storage/encryptedVaultStore'
import { isBackupOfVault, restoreEncryptedVaultBackup, type EncryptedVaultBackupV1 } from './storage/vaultBackup'
import {
  DEFAULT_AUTO_BACKUP, applyAutoBackupResult, autoBackupFailureText, flushSavedVaultBackups, readAutoBackupSettings,
  type AutoBackupWriteResult,
  saveAutoBackupSettings, updateAutoBackupFolder, type AutoBackupSettings,
} from './features/backup/autoBackup'
import { AutoBackupSettings as AutoBackupSettingsPanel } from './components/AutoBackupSettings'
import { collectEmergencyKitFacts, type EmergencyKitFacts } from './features/security/emergencyKit'
import {
  createEmergencyAccessCodeForVault,
  emergencyAccessSummary,
  readEmergencyAccessRecord,
  revokeEmergencyAccessCode,
  unlockWithEmergencyAccessCode,
  type EmergencyAccessSummary,
} from './features/security/emergencyAccessCode'
import { verifyVaultExportCredential } from './features/export/vaultExport'
import { loadRememberedKeyFile } from './features/keyfile/rememberedKeyFile'
import { commitRestoredServerAcceptance, type RestoredServerAcceptance, type RestoredServerChoices, commitPendingStaffKeyRotations, configureVaultSync, confirmOwnerRotationSigner, ensureOwnerRevocationCheckpoint, publishPendingOwnerRecoveryPublicKey, publishStaffRevocationKeys, readVaultSyncConfig, receiveOrganizationRotation, receiveStaffSharedKeyRotation, recoverVaultDeviceIfNeeded, refreshOwnerRevocationTrust, resolveVaultSyncConflict, resumeBootstrapCredential, stageOwnerRecoveryPublicKey, synchronizeVault, type PendingVaultSyncConflict, type VaultSyncConflictChoice, type VaultSyncConflictDescriptor, type VaultSyncConfig, type VaultSyncResult, type VaultSyncState } from './sync/vaultSync'
import { VaultSignerHolder } from './core/deviceIdentity'
import { importVaultWrappingKey } from './core/crypto'
import type { StaffKeyRotationResult, VaultSizeWarning } from './sync/vaultSync'
import { prepareDeviceSigner, projectVerifiedEd25519Raw32, readBoundDeviceId, readDeviceSigningPublicKey, rotateDeviceSigner } from './core/deviceSigningKey'
import { createInitialSetupPackage, createOwnerSigningCandidate, localBootstrapRotationSigner, parseOwnerRotationSigner, type InitialSetupPackageV1 } from './sync/bootstrapPackage'
import { noteSigningFailureNatively, type SigningPump } from './core/codeReiSigningBridge'
import {
  confirmWithWindowsHello,
  disableWindowsHelloForVault,
  enableWindowsHelloForVault,
  readWindowsHelloRecord,
  unlockWindowsHelloVault,
  windowsHelloAvailable,
} from './features/security/windowsHello'
import { createLockedSigningAuthority, ensureSigningState, readTrustedSigningState, repairSigningState } from './sync/signingState'
import { SyncHttpError } from './sync/syncClient'
import { registerVaultRecipientKey } from './sync/vaultRecipientKeyRegistration'
import { assertSigningDeviceIsThisClient, codeReiSigningFailure, startSigningWithRetry, startUnlockedCodeReiSigning } from './features/security/codeReiSigning'
import { listOwnDevices } from './sync/ownerAdministration'
import { indexedDbDeviceLocalStore } from './storage/deviceLocalStore'
import { usePwaUpdate } from './integrations/pwaUpdate'
import { usePublicListAuto, useSiteBreaches, useTwoFactorSites } from './features/security/useSiteBreaches'
import { entriesForAppHandoff, entriesForDesktopAutoType, fillOnlyHistoryView, fillOnlyViewEntries, hidesFillOnlySecrets, movesFillOnlyOutOfShared } from './features/vault/fillOnly'
import { clearCopiedSecretNow, copySecret, setClipboardClearSeconds } from './features/security/clipboardGuard'
import { DEFAULT_CLIPBOARD_CLEAR, clipboardClearPhrase, type ClipboardClearSeconds } from './features/security/clipboardClearDelay'
import { DEFAULT_EMAIL_BREACH_WATCH, type EmailBreachWatch, type HibpReply, type HibpTransport } from './features/security/emailBreaches'

// HIBP refuses keyed requests from a page (no CORS), so only the desktop app can ask, through Rust (hibp_account.rs).
const CompanySigningSettings = lazy(() => import('./components/CompanySigningSettings'))
const desktopHibpTransport: HibpTransport = (account, apiKey) => invoke<HibpReply>('hibp_breached_account', { account, apiKey })
import { breachAlertKeys, pendingBreachAlerts, useBreachAlertEnabled } from './features/security/breachAlert'
import { updateAuditIgnore } from './features/security/securityAudit'
import { upgradeEntryToHttps } from './features/security/unsecuredSites'
import { buildSiteBreachAudit, type SiteBreachRow } from './features/security/siteBreaches'
import { buildPasswordAudit } from './features/security/passwordSecurity'
import { isAuditIgnored } from './features/security/securityAudit'
import { buildDateExpiryAudit } from './features/vault/dateExpiry'
import { changeUnlockKey, type ChangeUnlockKeyInput, type ChangeUnlockKeyResult } from './features/security/changeUnlockKey'
import { adoptChangedUnlockKeySession } from './features/security/unlockKeySession'
import { BreachAlertDialog } from './components/BreachAlertDialog'
import { KeyboardShortcutsDialog } from './components/KeyboardShortcutsDialog'
import { SearchHelpMenu } from './components/SearchHelpMenu'
import { RecentlyDeletedDialog, type RecentlyDeletedRow } from './components/RecentlyDeletedDialog'
import { ActivityLogDialog } from './components/ActivityLogDialog'
import { noteActivity, noteVaultLocked, onActivityNoted, settleActivity, type ActivityRecord } from './features/vault/activityLog'
import { UNVERIFIED_RECIPIENT_PROOF, UnverifiedRecipientProof } from './sync/vaultSync'
import { DEFAULT_TRASH_RETENTION, SHARED_TRASH_RETENTION, type TrashRetention } from './features/vault/trashRetention'
import {
  keyboardShortcutAction,
  keyboardShortcutHint,
  keyboardShortcutLabel,
  readKeyboardShortcuts,
  saveKeyboardShortcuts,
  type KeyboardShortcutSettings,
} from './features/shortcuts/keyboardShortcuts'
import { generateTotp, totpConfigFromField } from './core/totp'
import { decryptVaultEnvelope } from './core'
import { exportableReferenceEntryKeys, referenceEntryKey, referencingEntries, resolveEntryReferences, resolveUsableEntryReferences } from './features/vault/fieldReferences'
import { openSitePage } from './integrations/sitePage'
import { WINDOW_MINIMIZED_EVENT, WINDOW_TO_TRAY_EVENT } from './desktop/quickAccess'
import { DEFAULT_QUICK_ACCESS_SETTINGS, readQuickAccessSettings } from './features/security/quickAccessSettings'
import { configureSshAgent, nextSshAgentRequest, readSshAgentEnabled, requestData, respondSshAgent, saveSshAgentEnabled, signAgentRequest, type AgentSignRequest, type AgentStatus } from './features/ssh/sshAgent'
import { rpIdMatchesOrigin } from './features/passkeys/webauthn'
import { answerPasskeyCreate, answerPasskeyGet, isExcludedByVault, needsLocalVerification } from './features/passkeys/passkeyAnswer'
import { providerCredentials, providerCredentialsKey, providerErrorText, setWindowsProvider, syncWindowsProvider, windowsProviderStatus, type WindowsProviderStatus } from './features/passkeys/windowsProvider'
import { createPasskeyEntry, findPasskeyCandidates, updatePasskeyCounter } from './features/passkeys/passkeyVault'
import { readNativePasskeyRequest, respondNativePasskey, setNativePasskeyUnlocked, type NativePasskeyRequest } from './features/passkeys/nativePasskey'
import { sentenceGap, getFormatLocale, getLocale, t, tKey, useLocale } from './i18n'
import { RepromptDialog } from './components/RepromptDialog'
import { entriesForExtension, quickActionNeedsReprompt, RepromptGrants, verifyRepromptPassphrase, verifyUserKekForEnvelope } from './features/security/itemReprompt'

type OpenDialog = 'recently-deleted' | 'entry' | 'tag-manager' | 'change-unlock-key' | 'import' | 'keepass-import' | 'export' | 'ssh-key' | 'ssh-agent' | 'windows-passkey' | 'extension' | 'sync' | 'sync-conflict' | 'accept-restored' | 'backup' | 'pairing' | 'owner-recovery' | 'staff-provisioning' | 'staff-suspension' | 'owner-transfer' | 'receive-owner-transfer' | 'security' | 'share-link-settings' | 'entry-history-settings' | 'vault-audit' | 'space-migration' | 'organize' | 'categories' | 'app-deliveries' | 'codeworks' | 'use-only-share' | 'use-only-received' | 'shortcuts' | 'travel-mode' | 'emergency-kit' | 'activity-log' | 'emergency-access' | 'print' | null
// Closing one of these loses what was typed or shown only once, so the search shortcut leaves them alone.
const DIALOGS_HOLDING_WORK: ReadonlySet<string> = new Set<OpenDialog & string>(['entry', 'change-unlock-key', 'import', 'keepass-import', 'ssh-key',
  'sync-conflict', 'accept-restored', 'pairing', 'owner-recovery', 'staff-provisioning', 'staff-suspension', 'owner-transfer', 'receive-owner-transfer',
  'space-migration', 'use-only-share', 'emergency-access', 'emergency-kit'])
type MobileView = 'tree' | 'list' | 'detail'
interface ActiveSyncConflict { pending: PendingVaultSyncConflict; conflicts: VaultSyncConflictDescriptor[] }

function App() {
  // Re-render the whole app when the language is switched in the settings window.
  useLocale()
  const [entries, setEntries] = useState<VaultEntry[]>([])
  // Travel mode is chosen per device. `entries` stays the full vault for every save; `shownEntries` is the
  // one list handed to screens, search, quick access, Auto-Type, the extension, passkeys, SSH and the audit.
  const [travelMode, setTravelMode] = useState(readTravelMode)
  // Share links: the relay address is kept per device; `sharingKey` is the item whose share window is open.
  const [shareRelayUrl, setShareRelayUrl] = useState(() => { try { return loadShareRelayUrl() } catch { return '' } })
  const [sharingKey, setSharingKey] = useState<string | null>(null)
  const [emergencyKit, setEmergencyKit] = useState<EmergencyKitFacts | null>(null)
  const shownEntries = useMemo(() => travelVisibleEntries(entries, travelMode), [entries, travelMode])
  // Item re-prompt: passes for marked items live only in memory for this unlock (five minutes each).
  const repromptGrants = useRef(new RepromptGrants())
  const [repromptRevision, setRepromptRevision] = useState(0)
  const [repromptRequest, setRepromptRequest] = useState<{ entry: VaultEntry; then: () => void } | null>(null)
  // A site that demands user verification, on a device without Windows Hello: the unlock key is asked for instead.
  const [passkeyCheck, setPasskeyCheck] = useState<{ rpId: string; settle: (verified: boolean) => void } | null>(null)
  // The extension keeps what it is sent for its session: a marked item goes there only while its pass lasts.
  // It is still handed the real values (`shownEntries`); this narrows that list just before it is sent.
  const extensionNarrow = useCallback((list: VaultEntry[]) => entriesForExtension(list, repromptGrants.current),
    // eslint-disable-next-line react-hooks/exhaustive-deps -- repromptRevision marks a pass given or run out.
    [repromptRevision])
  const [itemTemplates, setItemTemplates] = useState<Record<SpaceKind, ItemTemplateRecord[]>>({ shared: [], personal: [] })
  const [spaceProfiles, setSpaceProfiles] = useState<Record<SpaceKind, SpaceProfile>>({ shared: EMPTY_SPACE_PROFILE, personal: EMPTY_SPACE_PROFILE })
  /** Re-read both spaces' default user name and description after the session changed (unlock, sync, import). */
  const refreshSpaceProfiles = (target: VaultSession) => {
    void Promise.all([readLocalSpaceProfile('shared', target), readLocalSpaceProfile('personal', target)])
      .then(([shared, personal]) => { if (sessionRef.current === target) setSpaceProfiles({ shared, personal }) })
      .catch(() => undefined)
  }
  // Tag colors are the person's own, kept in the personal document for both spaces (tagColors.ts).
  const [tagColors, setTagColors] = useState<TagColors>(EMPTY_TAG_COLORS)
  /** Re-read the tag colors after the session changed outside this screen (unlock, pairing, sync). */
  const refreshTagColors = (target: VaultSession) => {
    void readLocalTagColors(target)
      .then((colors) => { if (sessionRef.current === target) setTagColors(colors) })
      .catch(() => undefined)
  }
  const [space, setSpace] = useState<SpaceKind>('shared')
  const [mode, setMode] = useState<ViewMode>('simple')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [showFavorites, setShowFavorites] = useState(false)
  const [detailId, setDetailId] = useState<string | null>(null)
  const [auditSelection, setAuditSelection] = useState<{ space: SpaceKind; id: string } | null>(null)
  const [listSelection, setListSelection] = useState<ListSelectionState>({ ids: [], anchorId: null })
  const focusList = useCallback(() => {
    window.setTimeout(() => document.querySelector<HTMLElement>('.list-pane .entry-card, .list-pane .primary.small')?.focus(), 0)
  }, [])
  const clearBulkSelection = useCallback(() => {
    setListSelection({ ids: [], anchorId: null })
    setDetailId(null)
    focusList()
  }, [focusList])
  const [search, setSearch] = useState('')
  const [archiveView, setArchiveView] = useState(false)
  const [openQuickActionGroup, setOpenQuickActionGroup] = useState<string | null>(null)
  const searchInput = useRef<HTMLInputElement>(null)
  const shortcutMenuButton = useRef<HTMLButtonElement>(null)
  const shortcutReturnFocus = useRef<HTMLButtonElement | null>(null)
  const [entrySort, setEntrySort] = useState<EntrySort>(() => readEntrySort())
  const [selectedTag, setSelectedTag] = useState<string | null>(null)
  const [shortcutSettings, setShortcutSettings] = useState(() => readKeyboardShortcuts())
  const [appState, setAppState] = useState<'booting' | 'unreadable' | 'incomplete' | 'setup' | 'locked' | 'unlocked'>('booting')
  const [sshAgentEnabled, setSshAgentEnabled] = useState(readSshAgentEnabled)
  const [windowsPasskey, setWindowsPasskey] = useState<WindowsProviderStatus | null>(null)
  const [windowsPasskeyBusy, setWindowsPasskeyBusy] = useState(false)
  const [windowsPasskeyError, setWindowsPasskeyError] = useState('')
  const windowsPasskeySynced = useRef('')
  const [sshAgentState, setSshAgentState] = useState<AgentStatus>({ enabled: false, running: false, pipeConflict: false, message: t('切になっています。') })
  const [sshAgentRequest, setSshAgentRequest] = useState<AgentSignRequest | null>(null)
  const [publicListAuto, setPublicListAuto] = usePublicListAuto()
  const siteBreaches = useSiteBreaches(appState === 'unlocked' && publicListAuto)
  const twoFactorSites = useTwoFactorSites(appState === 'unlocked' && publicListAuto)
  // Breach alert: raised at once for logins whose site turned up in the breach list. "Told" is kept in memory
  // only, so a lock or "Later" means the next unlock tells again until the password is changed.
  const [breachAlertOn, setBreachAlertOn] = useBreachAlertEnabled()
  const [lockWithComputer, setLockWithComputer] = useState(() => { try { return readLockWithComputer() } catch { return true } })
  const [breachAlert, setBreachAlert] = useState<SiteBreachRow[] | null>(null)
  const breachTold = useRef(new Set<string>())
  const replacesIncompleteVault = useRef(false)
  const currentAppState = useRef(appState)
  currentAppState.current = appState
  const senderQueue = useRef<Promise<void>>(Promise.resolve())
  const [senderError, setSenderError] = useState<string | null>(null)
  const [observationUnavailable, setObservationUnavailable] = useState(false)
  const [pendingRequests, setPendingRequests] = useState<PendingRequest[]>([])
  const [session, setSession] = useState<VaultSession | null>(null)
  const isOwner = session?.identity.role === 'owner' && session.identity.userId === session.identity.ownerUserId
  const canWriteShared = Boolean(isOwner || session?.identity.role === 'manager')
  const canWriteSharedRef = useRef(canWriteShared)
  canWriteSharedRef.current = canWriteShared
  // Fill-only shared items (fillOnly.ts): members who cannot write get `viewEntries`, with those items' secrets
  // emptied, for every screen, copy, export, history and quick access. `shownEntries` (real values) stays for
  // saves, the browser extension's fill, passkeys and the SSH agent, which use a value without showing it.
  const viewEntries = useMemo(() => fillOnlyViewEntries(shownEntries, canWriteShared), [shownEntries, canWriteShared])
  const exportEntries = useMemo(() => fillOnlyViewEntries(entries, canWriteShared), [entries, canWriteShared])
  const autoTypeEntries = useMemo(() => entriesForDesktopAutoType(viewEntries, canWriteShared), [viewEntries, canWriteShared])
  const [referenceEntryKeys, setReferenceEntryKeys] = useState<ReadonlySet<string>>(new Set())
  const canUseReference = useCallback((entry: VaultEntry) => referenceEntryKeys.has(referenceEntryKey(entry)), [referenceEntryKeys])
  // The audit leaves out items this member may only fill: their emptied view would read as "no password",
  // and comparing their real values with the member's own would tell which passwords are the same.
  const usableEntries = useMemo(() => resolveUsableEntryReferences(viewEntries, { canUse: canUseReference })
    .filter(entry => !hidesFillOnlySecrets(entry, canWriteShared)), [canUseReference, canWriteShared, viewEntries])
  const [windowsHelloTarget, setWindowsHelloTarget] = useState<LocalVaultUnlockTarget | null>(null)
  // The emergency access code: the lock screen target, what the settings show, and whether this session was opened with it.
  const [emergencyAccessTarget, setEmergencyAccessTarget] = useState<LocalVaultUnlockTarget | null>(null)
  const [securityKeyTarget, setSecurityKeyTarget] = useState<LocalVaultUnlockTarget | null>(null)
  const [myNumberCardTarget, setMyNumberCardTarget] = useState<LocalVaultUnlockTarget | null>(null)
  const [myNumberCardProtectionReady, setMyNumberCardProtectionReady] = useState(false)
  const [emergencyAccess, setEmergencyAccess] = useState<EmergencyAccessSummary | null>(null)
  const [openedWithEmergencyCode, setOpenedWithEmergencyCode] = useState(false)
  const [windowsHelloEnabled, setWindowsHelloEnabled] = useState(false)
  const brokerStatus = useBrokerStatus()
  const windowsHelloSigningRef = useRef({ target: windowsHelloTarget, enabled: windowsHelloEnabled })
  windowsHelloSigningRef.current = { target: windowsHelloTarget, enabled: windowsHelloEnabled }
  const [windowsHelloAvailability, setWindowsHelloAvailability] = useState<'checking' | 'available' | 'unavailable'>(() => isTauri() ? 'checking' : 'unavailable')
  const [appHandoffSelections, setAppHandoffSelections] = useState<AppHandoffSelection[]>([])
  const [probeApproval, setProbeApproval] = useState<DesktopProbeApproval | null>(null)
  const [probeBusy, setProbeBusy] = useState(false)
  const probeInFlight = useRef<string | null>(null)
  const [appPairing, setAppPairing] = useState<PendingAppPairing | null>(null)
  const [appPairingBusy, setAppPairingBusy] = useState(false)
  const [passkeyRequest, setPasskeyRequest] = useState<NativePasskeyRequest | null>(null)
  // Standing grants and handoff history stored inside the vault (encrypted). In memory only while unlocked.
  const [appAccess, setAppAccessState] = useState<AppAccessState>(EMPTY_APP_ACCESS)
  const appAccessRef = useRef(appAccess)
  const setAppAccess = useCallback((next: AppAccessState) => {
    appAccessRef.current = next
    setAppAccessState(next)
  }, [])
  const appAccessWrites = useRef({ pending: 0 })
  // Pairing ledger held by the broker. It is not part of the vault, so re-read it via the extension each time
  // the screen is opened.
  const [pairedApps, setPairedApps] = useState<PairedApp[]>([])
  const [dialog, setDialogState] = useState<OpenDialog | 'password-generator'>(null)
  const autofillKeysMenuButton = useRef<HTMLButtonElement>(null)
  // Ids of the items chosen for printing, in list order; read only while the print dialog is open.
  const [printIds, setPrintIds] = useState<string[]>([])
  const travelModeRef = useRef(travelMode)
  travelModeRef.current = travelMode
  // Whole-vault tools would show or rewrite the hidden items, so travel mode keeps them closed.
  const setDialog = useCallback((next: OpenDialog | 'password-generator') => {
    if (!travelModeAllowsDialog(next, travelModeRef.current)) { setNotice(t('旅行モードの間は使えません。設定で旅行モードを切にしてください。')); return }
    setDialogState(next)
  }, [])
  const closePasswordGenerator = () => {
    setDialog(null)
    requestAnimationFrame(() => autofillKeysMenuButton.current?.focus())
  }
  const [attachmentPreviewActive, setAttachmentPreviewActive] = useState(false)
  const [attachmentPreviewCloseToken, setAttachmentPreviewCloseToken] = useState(0)
  const [entryHistory, setEntryHistory] = useState<{ entryId: string; space: SpaceKind; title: string; current: VaultEntry; versions: VaultEntryVersion[] } | null>(null)
  const [recentlyDeleted, setRecentlyDeleted] = useState<RecentlyDeletedRow[]>([])
  const [trashUndo, setTrashUndo] = useState<{ space: SpaceKind; ids: readonly string[]; message: string } | null>(null)
  const [activityRows, setActivityRows] = useState<ActivityRecord[]>([])
  const [syncInitialTrust, setSyncInitialTrust] = useState<VaultSyncConfig['initialTrust']>()
  const [trashRetention, setTrashRetention] = useState<TrashRetention>(DEFAULT_TRASH_RETENTION)
  // How long a copied secret stays on the clipboard; read from the encrypted personal settings.
  const [clipboardClear, setClipboardClear] = useState<ClipboardClearSeconds>(DEFAULT_CLIPBOARD_CLEAR)
  const [equivalentDomains, setEquivalentDomains] = useState<EquivalentDomainSettings>(EMPTY_EQUIVALENT_DOMAIN_SETTINGS)
  const [emailBreachWatch, setEmailBreachWatch] = useState<EmailBreachWatch>(DEFAULT_EMAIL_BREACH_WATCH)
  const [recentImports, setRecentImports] = useState<ReadonlySet<string>>(new Set())
  const [keePassRoom, setKeePassRoom] = useState<Partial<Record<SpaceKind, number>>>({})
  const [classifyRecent, setClassifyRecent] = useState(false)
  const [ownerRecoveryTarget, setOwnerRecoveryTarget] = useState<string | undefined>()
  const [draftParent, setDraftParent] = useState<string | null>(null)
  const [editingId, setEditingId] = useState<string | undefined>()
  const [mobileView, setMobileView] = useState<MobileView | 'menu'>('list')
  // Column widths the person dragged to; null keeps the stylesheet's defaults for the window size.
  const workspaceRef = useRef<HTMLElement | null>(null)
  const [paneWidths, setPaneWidths] = useState<PaneWidths | null>(() => parsePaneWidths(localStorage.getItem(PANE_WIDTHS_KEY)))
  const changePaneWidths = useCallback((next: PaneWidths) => {
    setPaneWidths(next)
    localStorage.setItem(PANE_WIDTHS_KEY, JSON.stringify(next))
  }, [])
  const [online, setOnline] = useState(navigator.onLine)
  const [notice, setNotice] = useState('')
  const [certificateCleanupFailed, setCertificateCleanupFailed] = useState(false)
  const cleanUpClientCertificates = useCallback(() => {
    if (clientCertificateDesktopAvailable()) {
      void removeSessionInstalledCertificates().then(
        () => setCertificateCleanupFailed(false),
        () => setCertificateCleanupFailed(true),
      )
    }
  }, [])
  useEffect(() => { cleanUpClientCertificates() }, [cleanUpClientCertificates])
  const [bootstrapCredentialResult, setBootstrapCredentialResult] = useState<VaultSyncResult['bootstrapCredentialReplaced']>()
  const changeShortcutSettings = (next: KeyboardShortcutSettings) => {
    setShortcutSettings(next)
    try { saveKeyboardShortcuts(next) } catch { setNotice(t('近道の設定を保存できませんでした')) }
  }
  const closeShortcutDialog = () => {
    const returnFocus = shortcutReturnFocus.current ?? shortcutMenuButton.current
    shortcutReturnFocus.current = null
    setDialog(null)
    window.setTimeout(() => returnFocus?.focus(), 0)
  }
  // The environment-variable item: this PC's name (the registry is per PC) and whether a register/remove is running.
  const [envComputer, setEnvComputer] = useState<string | null>(null)
  const [envBusy, setEnvBusy] = useState(false)
  const [signingError, setSigningError] = useState('')
  const [signingPending, setSigningPending] = useState<'owner' | 'staff' | 'repair' | null>(null)
  const [dismissedSigningError, setDismissedSigningError] = useState('')
  const [automaticSigningWarning, setAutomaticSigningWarning] = useState(false)
  const [signingRepairAvailable, setSigningRepairAvailable] = useState(false)
  const [signingRepairBusy, setSigningRepairBusy] = useState(false)
  const [syncState, setSyncState] = useState<VaultSyncState>('unconfigured')
  const [syncConfigured, setSyncConfigured] = useState(false)
  const [serverRolledBack, setServerRolledBack] = useState(false)
  const [syncLabel, setSyncLabel] = useState<string>(tKey('同期未設定'))
  const recipientProofFailureRef = useRef(false)
  const [recipientProofWarning, setRecipientProofWarning] = useState(false)
  const [sizeWarning, setSizeWarning] = useState<VaultSizeWarning>()
  const [sizeWarningClosed, setSizeWarningClosed] = useState(false)
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null)
  const [syncTrigger, setSyncTrigger] = useState(0)
  const [activeSyncConflict, setActiveSyncConflict] = useState<ActiveSyncConflict | null>(null)
  const [autoLockMinutes, setAutoLockMinutes] = useState<AutoLockMinutes>(() => {
    try { return readAutoLockMinutes() } catch { return 5 }
  })
  const pwaUpdate = usePwaUpdate()
  const captureLifetime = useRef<AbortController | null>(null)
  const [captureExtensionId, setCaptureExtensionId] = useState('')
  const [captureQueuePaused, setCaptureQueuePaused] = useState(false)
  const [captureResumeRevision, setCaptureResumeRevision] = useState(0)
  const sessionRef = useRef<VaultSession | null>(null)
  const staffRotationAccess = useRef<{ key: CryptoKey; personalDek: Uint8Array; lifetime: AbortController } | null>(null)
  const [savingEntry] = useState(() => new SaveTurns())
  /** The item as it was when its form was filled. */
  const editedFrom = useRef<VaultEntry | undefined>(undefined)
  const appHandoffSessionGeneration = useRef(0)
  const entriesRef = useRef(entries)
  const desktopAppHandoffPumpRef = useRef<DesktopAppHandoffPump | null>(null)
  const passkeyRequestRef = useRef<NativePasskeyRequest | null>(null)
  const handledPasskeyRequests = useRef(new Set<string>())
  const signerHolder = useRef(new VaultSignerHolder())
  const signerActivation = useRef<Promise<void>>(Promise.resolve())
  const signingShutdown = useRef<Promise<void>>(Promise.resolve())
  const signingUnlock = useRef<SigningUnlock | null>(null)
  const [signingEndsAt, setSigningEndsAt] = useState<number | null>(null)
  const [signingApprovalWaiting, setSigningApprovalWaiting] = useState(0)
  const [signingHours, setSigningHours] = useState(() => {
    try { return readSigningHours() } catch { return DEFAULT_SIGNING_HOURS }
  })
  const signerLifecycle = useRef(0)
  // CR-BUG-0178: wakes a signing start that is waiting to retry, when the vault is locked or started again.
  const signerRetryWake = useRef<AbortController | null>(null)
  const signingPump = useRef<SigningPump | null>(null)
  const sshAgentPolling = useRef(false)
  const runningSyncSession = useRef<VaultSession | null>(null)
  const activeSyncConflictRef = useRef<ActiveSyncConflict | null>(null)
  sessionRef.current = session
  entriesRef.current = entries
  const shownEntriesRef = useRef(shownEntries)
  shownEntriesRef.current = shownEntries
  const updateAppAccess = useCallback((transform: (state: AppAccessState, items: VaultEntry[]) => AppAccessState) => {
    const queue = appAccessWrites.current
    const identity = sessionRef.current?.identity
    queue.pending += 1
    return savingEntry.inBackground(async () => {
      const current = sessionRef.current
      const before = entriesRef.current
      if (!current || current.identity !== identity || activeSyncConflictRef.current) throw new Error('Vault is unavailable')
      const base = await readLocalAppAccess(current)
      if (sessionRef.current !== current || entriesRef.current !== before) throw new Error('Vault changed')
      const state = transform(base, before)
      const saved = await saveLocalVault(before, current, state)
      return applySavedAppAccess(current, sessionRef.current, saved, state, (committed, access) => {
        sessionRef.current = committed
        setSession(committed)
        setAppAccess(access)
      })
    }).finally(() => { queue.pending -= 1 })
  }, [savingEntry, setAppAccess])
  // "Recently used": the personal recent-use map, kept only in memory and in the encrypted personal document.
  const [recentUse, setRecentUse] = useState<RecentUseMap>(() => new Map())
  const recentUseRef = useRef<RecentUseMap>(recentUse)
  const recentUseRetry = useRef<number | undefined>(undefined)
  const flushRecentUseRef = useRef<() => Promise<void>>(async () => undefined)
  useEffect(() => {
    if (appState !== 'unlocked' || !session) {
      window.clearTimeout(recentUseRetry.current); recentUseRetry.current = undefined
      recentUseRef.current = new Map(); setRecentUse(recentUseRef.current)
      return
    }
    let active = true
    // A save or a sync may bring uses from another device; merge so a use not yet written here is kept.
    void readLocalRecentUse(session).then((stored) => {
      if (!active) return
      recentUseRef.current = mergeRecentUse(recentUseRef.current, stored)
      setRecentUse(recentUseRef.current)
    }).catch(() => undefined)
    return () => { active = false }
  }, [appState, session])
  // The extension fills on its own; it keeps which item it filled until the app takes the list here.
  useEffect(() => {
    if (appState !== 'unlocked') return
    let active = true
    const pull = async () => {
      const uses = await pullFillUses()
      if (!active || uses.length === 0) return
      for (const use of uses) recentUseRef.current = recordRecentUse(recentUseRef.current, use.id, use.at)
      setRecentUse(recentUseRef.current)
      void flushRecentUseRef.current()
    }
    void pull()
    const timer = window.setInterval(() => void pull(), 30_000)
    return () => { active = false; window.clearInterval(timer) }
  }, [appState])
  const noteEntryUse = useCallback((entryId: string) => {
    recentUseRef.current = recordRecentUse(recentUseRef.current, entryId, new Date().toISOString())
    setRecentUse(recentUseRef.current)
    void flushRecentUseRef.current()
  }, [])
  useEffect(() => {
    if (appState !== 'unlocked' || !session) { setReferenceEntryKeys(new Set()); return }
    let active = true
    const current = session
    void Promise.all([
      decryptVaultEnvelope(current.shared.envelope, current.shared.dek),
      decryptVaultEnvelope(current.personal.envelope, current.personal.dek),
    ]).then(([shared, personal]) => {
      if (active && sessionRef.current === current) {
        setReferenceEntryKeys(exportableReferenceEntryKeys(entriesRef.current, { shared, personal }, current.identity.userId))
      }
    }).catch(() => { if (active && sessionRef.current === current) setReferenceEntryKeys(new Set()) })
    return () => { active = false }
  }, [appState, session])
  useEffect(() => {
    let active = true
    void configureSshAgent(sshAgentEnabled, appState === 'unlocked', shownEntries)
      .then(status => { if (active) setSshAgentState(status) })
      .catch(() => { if (active) setSshAgentState({ enabled: sshAgentEnabled, running: false, pipeConflict: false, message: t('SSH agent を始められませんでした。') }) })
    if (appState !== 'unlocked') setSshAgentRequest(null)
    return () => { active = false }
  }, [appState, shownEntries, sshAgentEnabled])
  useEffect(() => {
    if (!sshAgentEnabled || appState !== 'unlocked' || !isTauri()) return
    let active = true
    const poll = async () => {
      if (!active || sshAgentPolling.current || sshAgentRequest) return
      sshAgentPolling.current = true
      try { const request = await nextSshAgentRequest(); if (active && request) setSshAgentRequest(request) }
      finally { sshAgentPolling.current = false }
    }
    void poll()
    const timer = window.setInterval(() => void poll(), 400)
    return () => { active = false; window.clearInterval(timer) }
  }, [appState, sshAgentEnabled, sshAgentRequest])
  // Windows passkey provider: read its state once, then keep Windows' list of KagiHub
  // passkeys (names and ids only) equal to the open vault's.
  useEffect(() => {
    if (!isTauri()) return
    let active = true
    void windowsProviderStatus().then(status => { if (active) setWindowsPasskey(status) }).catch(() => {})
    return () => { active = false }
  }, [])
  const windowsPasskeyList = useMemo(() => providerCredentials(shownEntries), [shownEntries])
  useEffect(() => {
    const registered = windowsPasskey?.state === 'disabled' || windowsPasskey?.state === 'enabled'
    if (!registered || appState !== 'unlocked') return
    const key = providerCredentialsKey(windowsPasskeyList)
    if (windowsPasskeySynced.current === key) return
    windowsPasskeySynced.current = key
    void syncWindowsProvider(windowsPasskeyList).catch(() => { windowsPasskeySynced.current = '' })
  }, [appState, windowsPasskey, windowsPasskeyList])
  const openWindowsPasskey = () => { setWindowsPasskeyError(''); setDialog('windows-passkey'); void windowsProviderStatus().then(setWindowsPasskey).catch(() => {}) }
  const changeWindowsPasskey = async (enabled: boolean) => {
    setWindowsPasskeyBusy(true); setWindowsPasskeyError('')
    try { windowsPasskeySynced.current = ''; setWindowsPasskey(await setWindowsProvider(enabled)) }
    catch (error) { setWindowsPasskeyError(providerErrorText(error)) }
    finally { setWindowsPasskeyBusy(false) }
  }
  const changeSshAgent = (enabled: boolean) => {
    try { saveSshAgentEnabled(enabled); setSshAgentEnabled(enabled) }
    catch { setNotice(t('SSH agent の設定を保存できませんでした')) }
  }
  const answerSshAgent = async (allow: boolean) => {
    const request = sshAgentRequest
    if (!request) return
    setSshAgentRequest(null)
    try {
      const entry = shownEntriesRef.current.find(item => item.id === request.keyId && item.kind === 'ssh-key')
      const signature = allow && entry ? await signAgentRequest(entry, requestData(request)) : undefined
      await respondSshAgent(request.requestId, signature)
      setNotice(signature ? t('{processName} に {keyTitle} の署名結果を返しました', { processName: request.processName, keyTitle: request.keyTitle }) : t('{processName} の署名を断りました', { processName: request.processName }))
    } catch { setNotice(t('SSH の署名を返せませんでした')) }
  }
  passkeyRequestRef.current = passkeyRequest
  const autoLockActivity = useRef(createAutoLockActivityClock())
  // When the deadline was first held open by a waiting request; null while nothing is waiting.
  const autoLockDeferredSince = useRef<number | null>(null)
  const nativeFileDialogOpen = useRef(false)
  const exportButton = useRef<HTMLButtonElement>(null)
  // The clipboard clear delay follows the personal settings of whatever is open now: read again after
  // unlocking and after every save or sync (another device may have changed it); back to 30 s when locked.
  useEffect(() => {
    if (!session) { setClipboardClearSeconds(DEFAULT_CLIPBOARD_CLEAR); setClipboardClear(DEFAULT_CLIPBOARD_CLEAR); return }
    let active = true
    readLocalClipboardClearSeconds(session).then((choice) => {
      if (!active) return
      setClipboardClearSeconds(choice); setClipboardClear(choice)
    }).catch(() => undefined)
    return () => { active = false }
  }, [session])
  // Equivalent domains (apple.com = icloud.com) also follow the personal settings; the extension gets the
  // groups with the next sync (the sync effect below depends on them). Emptied when locked.
  useEffect(() => {
    if (!session) { setExtensionEquivalentDomains([]); setEquivalentDomains(EMPTY_EQUIVALENT_DOMAIN_SETTINGS); return }
    let active = true
    readLocalEquivalentDomains(session).then((value) => {
      if (!active) return
      setExtensionEquivalentDomains(resolveEquivalentDomainGroups(value)); setEquivalentDomains(value)
    }).catch(() => undefined)
    return () => { active = false }
  }, [session])
  // The e-mail breach watch (and its HIBP key) also lives in the personal settings; forgotten when locked.
  useEffect(() => {
    if (!session) { setEmailBreachWatch(DEFAULT_EMAIL_BREACH_WATCH); return }
    let active = true
    readLocalEmailBreachWatch(session).then((watch) => { if (active) setEmailBreachWatch(watch) }).catch(() => undefined)
    return () => { active = false }
  }, [session])
  // Automatic encrypted backup (desktop only, settings per device). The bytes written are the same
  // ciphertext as the manual backup; Rust only writes them inside the chosen folder (auto_backup.rs).
  const [autoBackup, setAutoBackup] = useState<AutoBackupSettings>(() => isTauri() ? readAutoBackupSettings() : DEFAULT_AUTO_BACKUP)
  const [autoBackupPicking, setAutoBackupPicking] = useState(false)
  const autoBackupRef = useRef(autoBackup)
  autoBackupRef.current = autoBackup
  const storeAutoBackup = useCallback((next: AutoBackupSettings) => {
    autoBackupRef.current = next; setAutoBackup(next)
    try { saveAutoBackupSettings(next) } catch { setNotice(t('自動バックアップの設定を保存できませんでした')) }
  }, [])
  const maybeAutoBackup = useCallback(() => {
    void flushSavedVaultBackups(() => autoBackupRef.current,
      (request) => invoke<AutoBackupWriteResult>('auto_backup_write_saved', { ...request }),
      (result) => {
        const settings = applyAutoBackupResult(autoBackupRef.current, result)
        if (!settings) return
        storeAutoBackup(settings)
        if (settings.lastFailure) setNotice(autoBackupFailureText(settings.lastFailure, settings.lastCleanupFailures))
      }).catch(() => setNotice(autoBackupFailureText('AUTO_BACKUP_WRITE_FAILED')))
  }, [storeAutoBackup])
  useEffect(() => {
    if (!isTauri() || !autoBackup.enabled || !autoBackup.folder) return
    const unwatch = watchSavedVaultBackups(maybeAutoBackup)
    const timer = window.setInterval(maybeAutoBackup, 10 * 60 * 1000)
    maybeAutoBackup()
    return () => { unwatch(); window.clearInterval(timer) }
  }, [autoBackup.enabled, autoBackup.folder, maybeAutoBackup])
  const pickAutoBackupFolder = async () => {
    setAutoBackupPicking(true)
    try {
      const folder = await invoke<string | null>('auto_backup_pick_folder')
      if (folder) storeAutoBackup(updateAutoBackupFolder(autoBackupRef.current, folder))
    } catch { setNotice(t('フォルダーを選べませんでした')) }
    finally { setAutoBackupPicking(false) }
  }
  const stopSigning = useCallback(() => {
    signerLifecycle.current += 1
    signerRetryWake.current?.abort()
    signingUnlock.current = null
    setSigningEndsAt(null)
    setSigningApprovalWaiting(0)
    setAutomaticSigningWarning(false)
    setSigningError(''); setSigningPending(null); setSigningRepairAvailable(false)
    const pump = signingPump.current
    signingPump.current = null
    if (pump) signingShutdown.current = stopVaultSigning(signerHolder.current, () => pump.stop()).catch(() => undefined)
    else signerHolder.current.clear()
  }, [])
  const closeVaultWindow = useCallback(() => {
    setTrashUndo(null)
    // The keys go before anything can be saved: the lock row waits (naming no item) for the next unlock.
    noteVaultLocked()
    // A secret copied while unlocked must not outlive the unlock.
    void clearCopiedSecretNow()
    // Every re-prompt pass is forgotten with the unlock.
    repromptGrants.current.clear()
    setRepromptRequest(null)
    // Left unsettled, a waiting passkey request would keep the vault marked as saving after the next unlock.
    setPasskeyCheck((waiting) => { waiting?.settle(false); return null })
    setRepromptRevision((value) => value + 1)
    captureLifetime.current?.abort()
    // The extension seals unsaved logins to this key; it must not outlive the unlock it was handed out with.
    clearDesktopPasswordCaptureKey()
    setCaptureExtensionId('')
    if (isTauri()) {
      cleanUpClientCertificates()
      const generation = ++appHandoffSessionGeneration.current
      void invoke('app_handoff_set_vault_unlocked', { unlocked: false, generation }).then(reportVaultHolder).catch(() => undefined)
      void setNativePasskeyUnlocked(false).catch(() => undefined)
      const pendingPasskey = passkeyRequestRef.current
      if (pendingPasskey) {
        handledPasskeyRequests.current.add(pendingPasskey.request_id)
        void respondNativePasskey(pendingPasskey).catch(() => undefined)
      }
    }
    desktopAppHandoffPumpRef.current?.stop()
    desktopAppHandoffPumpRef.current = null
    // Drops the device's use_only fill key binding; a failure must never keep the vault open.
    void unbindUseOnlyFillOnLock().catch(() => undefined)
    setAppHandoffSelections([])
    setProbeApproval(null)
    setPasskeyRequest(null)
    handledPasskeyRequests.current.clear()
    applyVaultWindowLock(sessionRef.current, () => { void lockBrowserExtension() })
    staffRotationAccess.current?.lifetime.abort()
    staffRotationAccess.current = null
    sessionRef.current = null
    entriesRef.current = []
    activeSyncConflictRef.current = null
    setActiveSyncConflict(null)
    setServerRolledBack(false)
    setAuditSelection(null)
    setBootstrapCredentialResult(undefined)
    setSession(null); setEntries([]); setItemTemplates({ shared: [], personal: [] }); setSpaceProfiles({ shared: EMPTY_SPACE_PROFILE, personal: EMPTY_SPACE_PROFILE }); setTagColors(EMPTY_TAG_COLORS); setSelectedId(null); setShowFavorites(false); setDetailId(null); setListSelection({ ids: [], anchorId: null }); setDialog(null); setSharingKey(null); setEntryHistory(null); setAppAccess(EMPTY_APP_ACCESS)
    setSearch(''); setSelectedTag(null); setArchiveView(false); setMobileView('list')
    setRecentImports(new Set()); setClassifyRecent(false); setActivityRows([]); setSyncInitialTrust(undefined); setOpenedWithEmergencyCode(false); setEmergencyAccess(null)
    breachTold.current = new Set(); setBreachAlert(null)
    setSyncConfigured(false)
    recipientProofFailureRef.current = false; setRecipientProofWarning(false)
    setSizeWarning(undefined); setSizeWarningClosed(false)
    setSyncState('unconfigured'); setSyncLabel(tKey('同期未設定')); setLastSyncedAt(null); setAppState('locked')
  }, [cleanUpClientCertificates, setDialog])
  const lockVault = useCallback(() => {
    stopSigning()
    if (sessionRef.current) closeVaultWindow()
  }, [closeVaultWindow, stopSigning])
  const lockVaultForInactivity = useCallback(() => {
    if (!isTauri() || !signingPump.current) stopSigning()
    closeVaultWindow()
  }, [closeVaultWindow, stopSigning])
  const signingWithinDeadline = useCallback(() => {
    const deadline = signingUnlock.current?.deadline
    if (!deadline) return false
    if (!signingDeadlineExpired(deadline)) return true
    lockVault()
    return false
  }, [lockVault])
  const recordSigningUnlock = (unlocked: VaultSession) => {
    if (!isTauri()) return
    const { organizationId, userId, role } = unlocked.identity
    const binding = JSON.stringify([unlocked.shared.envelope.vaultId, organizationId, userId, role])
    const { unlock, reuse } = renewSigningUnlock(signingUnlock.current, binding, signingHours * SIGNING_HOUR_MS)
    if (signingUnlock.current && !reuse) stopSigning()
    signingUnlock.current = unlock
    if (signingPump.current) setSigningEndsAt(unlock.deadline.wall)
  }

  // CR-BUG-0170: unlocking starts the Code:Rei signing pump (which publishes the signer session to the
  // broker); locking stops it. A failure is shown in the red band instead of being dropped.
  const activateDeviceSigner = useCallback(async (activeSession: VaultSession, repair = false): Promise<void> => {
    if (isTauri() && !signingWithinDeadline()) return
    const lifecycle = signerLifecycle.current
    setSigningError(''); setSigningPending(null); setSigningRepairAvailable(false); setDismissedSigningError('')
    setAutomaticSigningWarning(false)
    signerRetryWake.current?.abort()
    const wake = new AbortController()
    signerRetryWake.current = wake
    // Waits before the next start; the 'online' event, a lock or a newer start ends the wait early.
    const waitBeforeRetry = (ms: number) => new Promise<void>((resolve) => {
      const done = () => { clearTimeout(timer); window.removeEventListener('online', done); wake.signal.removeEventListener('abort', done); resolve() }
      const timer = setTimeout(done, ms)
      window.addEventListener('online', done)
      wake.signal.addEventListener('abort', done)
    })
    signerActivation.current = signerActivation.current.then(async () => {
      let waited = false
      try {
        // CR-BUG-0178: a network drop to the sync server is retried here until it answers, instead of
        // leaving the red band until the person locks and unlocks the vault.
        await startSigningWithRetry({
          isCurrent: () => signerLifecycle.current === lifecycle && !wake.signal.aborted,
          onWaiting: (message) => { waited = true; setSigningRepairAvailable(false); setSigningError(message) },
          wait: waitBeforeRetry,
          attempt: async () => {
            try {
              await signingShutdown.current
              if (signerLifecycle.current !== lifecycle || wake.signal.aborted) return
              await signingPump.current?.stop()
              signingPump.current = null
              await resumeBootstrapCredential(activeSession)
              const syncConfig = await readVaultSyncConfig(activeSession)
              if (!syncConfig) return
              if (await refreshOwnerRevocationTrust(activeSession, AbortSignal.any([wake.signal, AbortSignal.timeout(4_000)]))) {
                setSigningPending('owner')
                return
              }
              const devices = await listOwnDevices(activeSession)
              const currentDevices = devices.filter((device) => device.current && device.revokedAt === null)
              if (currentDevices.length !== 1) throw new Error('CURRENT_DEVICE_UNAVAILABLE')
              const current = currentDevices[0]!
              const bootstrapSigner = syncConfig.ownerRotationSigner
              const enrollmentOnly = !repair && !isTauri() && current.clientType === 'desktop' &&
                syncConfig.bootstrapCredential?.deviceId === current.id && bootstrapSigner?.deviceId === current.id
              if (!enrollmentOnly) assertSigningDeviceIsThisClient(current.clientType, isTauri())
              if (signerLifecycle.current !== lifecycle) throw new Error('DEVICE_SIGNING_KEY_SUPERSEDED')
              const dek = activeSession.personal.dek
              if (dek.length !== 32 || dek.every((byte) => byte === 0)) throw new Error('DEVICE_SIGNING_KEY_DEK_INVALID')
              const stillCurrent = () => signerLifecycle.current === lifecycle
              if (enrollmentOnly) {
                const local = await readDeviceSigningPublicKey(indexedDbDeviceLocalStore, current.id)
                if (local.signingKeyId !== bootstrapSigner.keyId || local.keyGeneration !== bootstrapSigner.generation ||
                    projectVerifiedEd25519Raw32(local.publicKeyBase64Url) !== bootstrapSigner.publicKey) {
                  throw new Error('SIGNING_REGISTRY_BINDING_MISMATCH')
                }
              }
              let prepared = await prepareDeviceSigner(signerHolder.current, indexedDbDeviceLocalStore, dek, current.id, stillCurrent)
              const updateRevocationTrust = async () => {
                const signal = AbortSignal.any([wake.signal, AbortSignal.timeout(12_000)])
                await ensureOwnerRevocationCheckpoint(activeSession, signal)
                await publishPendingOwnerRecoveryPublicKey(activeSession, signal)
                await publishStaffRevocationKeys(activeSession, signal)
              }
              const registerRecipientKey = () => {
                if (stillCurrent() && !wake.signal.aborted) {
                  // Key preparation cannot stop normal unlock or the Code:Rei signing service.
                  void registerVaultRecipientKey(activeSession, prepared, wake.signal).catch(() => undefined)
                }
              }
              let initialAuthority
              if (repair) {
                const repaired = await repairSigningState(activeSession, prepared, async (nextKeyGeneration) => {
                  prepared = await rotateDeviceSigner(signerHolder.current, indexedDbDeviceLocalStore, dek, prepared, nextKeyGeneration, stillCurrent)
                  return prepared
                })
                prepared = repaired.prepared
                initialAuthority = repaired.snapshot
              } else {
                try {
                  initialAuthority = await ensureSigningState(activeSession, prepared)
                } catch (error) {
                  // Fastify confirms an enrolled device's signature at the recipient-key endpoint.
                  if (!enrollmentOnly && error instanceof SyncHttpError && error.status === 404) {
                    registerRecipientKey()
                    await updateRevocationTrust()
                  }
                  throw error
                }
                // The installer labels its first device as desktop, including browser-created setup files.
                if (enrollmentOnly) assertSigningDeviceIsThisClient(current.clientType, isTauri())
                registerRecipientKey()
              }
              await updateRevocationTrust()
              const authorityConfig = await readVaultSyncConfig(activeSession)
              if (!authorityConfig) throw new Error('SIGNING_SYNC_NOT_CONFIGURED')
              const { baseUrl, deviceToken, ownerRotationSigner, revocationHistoryOrigin, ownerRevocationTrust: trust, ownerRecoveryPending } = authorityConfig
              if (activeSession.identity.role !== 'owner' && trust?.head &&
                  trust.staff?.[prepared.deviceId]?.signingKeyId !== prepared.signingKeyId) {
                setSigningPending('staff')
                return
              }
              if (!stillCurrent()) throw new Error('DEVICE_SIGNING_KEY_SUPERSEDED')
              const { organizationId, userId, ownerUserId, role } = activeSession.identity
              const readLockedAuthority = createLockedSigningAuthority({
                baseUrl, deviceToken, ownerRotationSigner, revocationHistoryOrigin, ownerRevocationTrust: trust, ownerRecoveryPending,
              }, { organizationId, userId, ownerUserId, role }, stillCurrent, wake.signal)
              const pump = await startUnlockedCodeReiSigning({
                holder: signerHolder.current, prepared, initialAuthority,
                readAuthority: () => {
                  const current = sessionRef.current
                  return current ? readTrustedSigningState(current) : readLockedAuthority()
                },
                canSign: () => stillCurrent() && (!isTauri() || signingWithinDeadline()),
                canConfirmApproval: () => sessionRef.current !== null,
                onApprovalWaiting: setSigningApprovalWaiting,
                onApprovalDeferred: () => { if (isTauri()) void invoke('notify_signing_approval_waiting').catch(() => undefined) },
                confirmApproval: async (kind, request) => {
                  const { target, enabled } = windowsHelloSigningRef.current
                  const current = sessionRef.current
                  if (!current) return null
                  if (!enabled || !target || !stillCurrent()) return false
                  const operation = signingApprovalLabel(kind)
                  setNotice(t('つないだアプリの「{operation}」を承認するには Windows Hello で確認してください。返答先 {replyTo}、内容のハッシュ {hash}', {
                    operation,
                    replyTo: request.path.split('/').at(-2) ?? request.request_id,
                    hash: request.body_sha256.slice(0, 12),
                  }))
                  const verified = await confirmWithWindowsHello(target, (userKek) =>
                    verifyUserKekForEnvelope(userKek, current.shared.envelope, current.identity.userId))
                  if (!sessionRef.current) return null
                  return verified && stillCurrent() && sessionRef.current === current &&
                    windowsHelloSigningRef.current.enabled && windowsHelloSigningRef.current.target === target
                },
                onRequestFailure: (failure) => {
                  noteSigningFailureNatively(failure)
                  if (!failure.approvalKind || !stillCurrent()) return
                  const operation = signingApprovalLabel(failure.approvalKind)
                  setNotice(failure.code === 'SIGNING_APPROVAL_DECLINED'
                    ? t('つないだアプリの「{operation}」は承認されず、署名しませんでした。', { operation })
                    : t('つないだアプリの「{operation}」に署名できませんでした。', { operation }))
                },
                onAutomaticSigningWarning: (warning) => {
                  if (stillCurrent()) setAutomaticSigningWarning(warning)
                },
                onRequestSigned: ({ approvalKind, auditRecorded }) => {
                  if (!approvalKind || !stillCurrent()) return
                  const operation = signingApprovalLabel(approvalKind)
                  setNotice(auditRecorded ? t('つないだアプリの {operation} に署名しました', { operation })
                    : t('つないだアプリの {operation} に署名しましたが、監査記録を保存できませんでした', { operation }))
                },
              })
              if (!stillCurrent()) { await pump.stop(); throw new Error('DEVICE_SIGNING_KEY_SUPERSEDED') }
              signingPump.current = pump
              if (signingUnlock.current) setSigningEndsAt(signingUnlock.current.deadline.wall)
            } catch (error) {
              // Leaves nothing half-started before the next try or the red band.
              await signingPump.current?.stop()
              signingPump.current = null
              signerHolder.current.clear()
              throw error
            }
          },
        })
        if (signingPump.current && signerLifecycle.current === lifecycle) {
          if (waited) setSigningError('')
          if (repair) setNotice(t('アプリの署名連携を更新しました'))
        }
      } catch (error) {
        if (signerLifecycle.current === lifecycle) {
          await signingPump.current?.stop()
          signingPump.current = null
          signerHolder.current.clear()
          if (error instanceof Error && error.message === 'SIGNED_KEY_RECOVERY_REQUIRED') {
            setSigningPending('repair')
            return
          }
          const failure = codeReiSigningFailure(error, repair)
          setSigningRepairAvailable(failure.repairAvailable)
          setSigningError(failure.message)
        }
      }
    })
    await signerActivation.current
  }, [signingWithinDeadline])

  const repairSigningBinding = useCallback(async () => {
    const activeSession = sessionRef.current
    if (!activeSession || signingRepairBusy) return
    setSigningRepairBusy(true)
    try {
      await activateDeviceSigner(activeSession, true)
    } finally {
      setSigningRepairBusy(false)
    }
  }, [activateDeviceSigner, signingRepairBusy])

  const clearSyncConflict = useCallback(() => {
    activeSyncConflictRef.current = null
    setActiveSyncConflict(null)
  }, [])

  const changeCurrentUnlockKey = async (input: ChangeUnlockKeyInput): Promise<ChangeUnlockKeyResult> => {
    const active = sessionRef.current
    if (!active) throw new Error(t('金庫を解錠してください。'))
    const changed = await changeUnlockKey(input)
    staffRotationAccess.current?.lifetime.abort()
    staffRotationAccess.current = null
    // The key change clears this device's emergency access code with the other device unlocks.
    try { setEmergencyAccess(emergencyAccessSummary(readEmergencyAccessRecord(active.shared.envelope.vaultId))) } catch { setEmergencyAccess(null) }
    const adopted = adoptChangedUnlockKeySession(active, sessionRef.current, changed.session)
    if (adopted) {
      sessionRef.current = adopted
      setSession(adopted)
      setSyncTrigger((value) => value + 1)
    }
    return changed
  }

  const reportRecipientProof = useCallback((failed: boolean) => {
    if (failed && !recipientProofFailureRef.current) noteActivity({ kind: 'recipient-proof-failed', space: 'shared' })
    recipientProofFailureRef.current = failed
    setRecipientProofWarning(failed)
  }, [])

  const applySyncResult = useCallback((result: VaultSyncResult): boolean => {
    setSyncConfigured(result.state !== 'unconfigured')
    setSyncState(result.state); setSyncLabel(result.label)
    if (result.label === t(UNVERIFIED_RECIPIENT_PROOF)) reportRecipientProof(true)
    if (result.state === 'synced') reportRecipientProof(false)
    // Any other outcome says nothing about the size, so the last word on it stays.
    if (result.state === 'synced' || result.sizeWarning) setSizeWarning(result.sizeWarning)
    // Being offline says nothing about what the server holds.
    if (result.state !== 'offline') setServerRolledBack(result.serverRolledBack === true)
    if (result.bootstrapCredentialReplaced) {
      setBootstrapCredentialResult(result.bootstrapCredentialReplaced)
    }
    // A synchronization that stopped halfway has already stored the space it finished, so the open vault takes
    // that in whatever the outcome says. Left behind, it would be refused by every later save.
    if (result.state === 'synced' || result.session !== sessionRef.current) {
      const pulled = withPulledEntries(entriesRef.current, result)
      sessionRef.current = pulled.session; entriesRef.current = pulled.entries
      setSession(pulled.session); setEntries(pulled.entries)
      setAppAccess(EMPTY_APP_ACCESS)
      void readLocalAppAccess(result.session).then(access => {
        if (sessionRef.current === result.session) setAppAccess(access)
      }).catch(() => undefined)
      void Promise.all([
        readLocalItemTemplateRecords('shared', result.session), readLocalItemTemplateRecords('personal', result.session),
      ]).then(([shared, personal]) => {
        if (sessionRef.current === result.session) setItemTemplates({ shared, personal })
      }).catch(() => undefined)
      refreshSpaceProfiles(result.session)
      refreshTagColors(result.session)
    }
    if (result.state === 'conflict') {
      if (result.pendingConflict && result.conflicts?.length) {
        const active = { pending: result.pendingConflict, conflicts: result.conflicts }
        activeSyncConflictRef.current = active
        setActiveSyncConflict(active)
        setDialog('sync-conflict')
      }
      return false
    }
    if (result.state !== 'synced') return false
    clearSyncConflict()
    setLastSyncedAt(new Date().toISOString())
    return true
  }, [clearSyncConflict, reportRecipientProof, setAppAccess, setDialog])

  useEffect(() => {
    markStartup('first_effect')
    // An interrupted unlock-key change leaves its stage behind; it is cleared before the vault is shown.
    void discardStaleUnlockKeyChangeStages().catch(() => 0).then(() => readStoredVaultState())
      .then((stored) => setAppState(stored === 'ready' ? 'locked' : stored === 'none' ? 'setup' : 'incomplete'))
      .catch(() => setAppState('unreadable'))
      .finally(() => { markStartup('vault_checked'); reportStartupTiming() })
  }, [])
  useEffect(() => {
    if (!isTauri()) { setWindowsHelloAvailability('unavailable'); return }
    let active = true
    void windowsHelloAvailable()
      .then(available => { if (active) setWindowsHelloAvailability(available ? 'available' : 'unavailable') })
      .catch(() => { if (active) setWindowsHelloAvailability('unavailable') })
    return () => { active = false }
  }, [])
  useEffect(() => {
    if (!isTauri()) { setWindowsHelloTarget(null); setWindowsHelloEnabled(false); return }
    if (appState !== 'locked') return
    let active = true
    void readLocalVaultUnlockTarget().then(target => {
      if (!active || !target) { if (active) { setWindowsHelloTarget(null); setWindowsHelloEnabled(false) } return }
      try {
        const record = readWindowsHelloRecord(target.vaultId)
        const enabled = record?.userId === target.userId
        setWindowsHelloTarget(enabled ? target : null)
        setWindowsHelloEnabled(enabled)
      } catch {
        setWindowsHelloTarget(null); setWindowsHelloEnabled(false)
      }
    }).catch(() => { if (active) { setWindowsHelloTarget(null); setWindowsHelloEnabled(false) } })
    return () => { active = false }
  }, [appState])
  useEffect(() => {
    if (appState !== 'locked') return
    let active = true
    void readLocalVaultUnlockTarget().then(target => {
      if (!active) return
      let held = false
      try { held = Boolean(target) && readEmergencyAccessRecord(target!.vaultId)?.userId === target!.userId }
      catch { held = false }
      setEmergencyAccessTarget(held ? target : null)
    }).catch(() => { if (active) setEmergencyAccessTarget(null) })
    return () => { active = false }
  }, [appState])
  useEffect(() => {
    if (appState !== 'locked') return
    let active = true
    void readLocalVaultUnlockTarget().then(target => {
      if (!active) return
      let held = false
      try { held = Boolean(target) && securityKeyUnlockAvailable() && (readSecurityKeyRecord(target!.vaultId)?.keys.length ?? 0) > 0 && readSecurityKeyRecord(target!.vaultId)?.userId === target!.userId }
      catch { held = false }
      setSecurityKeyTarget(held ? target : null)
    }).catch(() => { if (active) setSecurityKeyTarget(null) })
    return () => { active = false }
  }, [appState])
  useEffect(() => {
    if (appState !== 'locked') {
      setMyNumberCardTarget(null)
      setMyNumberCardProtectionReady(false)
      return
    }
    let active = true
    void readLocalVaultUnlockTarget().then(async target => {
      if (!active) return
      let held = false
      try { const record = target ? readMyNumberCardRecord(target.vaultId) : null; held = Boolean(target && record && record.userId === target.userId && record.cards.length > 0) }
      catch { held = false }
      const ready = held && await myNumberCardDeviceAvailable()
      if (!active) return
      setMyNumberCardProtectionReady(ready)
      setMyNumberCardTarget(held ? target : null)
    }).catch(() => { if (active) setMyNumberCardTarget(null) })
    return () => { active = false }
  }, [appState])
  const queueObservation = useCallback(() => {
    const status = currentAppState.current
    if (status !== 'locked' && status !== 'unlocked') return
    const observedAt = new Date().toISOString()
    senderQueue.current = senderQueue.current.then(() => invoke<void>('observe_status', { status, observedAt })).then(() => setObservationUnavailable(false)).catch(() => setObservationUnavailable(true))
  }, [])
  useEffect(() => {
    if (!isTauri()) return
    queueObservation()
  }, [appState, queueObservation])
  useEffect(() => {
    if (!isTauri() || appState !== 'locked') { setPendingRequests([]); return }
    let active = true
    const refresh = () => { void invoke<PendingRequest[]>('pending_requests').then((requests) => { if (active) setPendingRequests(requests) }).catch(() => { if (active) setPendingRequests([]) }) }
    refresh()
    const timer = window.setInterval(refresh, 2000)
    return () => { active = false; window.clearInterval(timer) }
  }, [appState])
  useEffect(() => {
    if (!isTauri()) return
    if (appState !== 'unlocked') {
      void setNativePasskeyUnlocked(false).catch(() => undefined)
      setPasskeyRequest(null)
      handledPasskeyRequests.current.clear()
      return
    }
    let active = true
    const heartbeat = () => { void setNativePasskeyUnlocked(true).catch(() => undefined) }
    const fallback = async (request: NativePasskeyRequest, reason: PasskeyFailure) => {
      handledPasskeyRequests.current.add(request.request_id)
      notePasskeyFailure(request.type, reason)
      setNotice(passkeyFailureMessage(reason))
      await respondNativePasskey(request).catch(() => undefined)
    }
    const poll = async () => {
      if (!active || passkeyRequestRef.current) return
      const request = await readNativePasskeyRequest().catch(() => null)
      if (!active || !request || handledPasskeyRequests.current.has(request.request_id)) return
      // Windows matched the caller's origin to rp_id before calling the plugin; the extension bridge did not.
      if (request.expires_at_ms <= Date.now()) { await fallback(request, 'expired'); return }
      if ('origin' in request && !rpIdMatchesOrigin(request.rp_id, request.origin)) { await fallback(request, 'origin'); return }
      if (request.type === 'passkey.create' && isExcludedByVault(request, shownEntriesRef.current
        .filter(entry => entry.kind === 'passkey').map(entry => itemFieldValue(entry, 'passkey-credential-id')))) {
        handledPasskeyRequests.current.add(request.request_id)
        notePasskeyFailure(request.type, 'excluded')
        setNotice(passkeyFailureMessage('excluded'))
        await respondNativePasskey(request, undefined, 'excluded').catch(() => undefined)
        return
      }
      if (request.type === 'passkey.get' && findPasskeyCandidates(shownEntriesRef.current, {
        rpId: request.rp_id, allowCredentials: request.allow_credentials,
      }).length === 0) {
        await fallback(request, 'no-passkey'); return
      }
      setPasskeyRequest(request)
    }
    heartbeat(); void poll()
    const heartbeatTimer = window.setInterval(heartbeat, 2_000)
    const pollTimer = window.setInterval(() => { void poll() }, 500)
    return () => {
      active = false
      window.clearInterval(heartbeatTimer); window.clearInterval(pollTimer)
      void setNativePasskeyUnlocked(false).catch(() => undefined)
    }
  }, [appState])
  useEffect(() => {
    if (!isTauri() || appState !== 'unlocked') return
    const lifetime = new AbortController()
    const { deviceId } = loadOrCreateDeviceIdentity(window.localStorage)
    const poll = () => {
      const current = sessionRef.current
      if (!current || lifetime.signal.aborted) return
      const isCurrent = () => !lifetime.signal.aborted && sessionRef.current === current && !activeSyncConflictRef.current
      // A save or a sync replaces the session object while the question to the person is still open.
      const isUnlocked = () => sessionRef.current?.identity.spaceIds.personal === current.identity.spaceIds.personal
      const keep = (before: VaultSession, saved: VaultSession) => {
        if (sessionRef.current === before && saved !== before) { sessionRef.current = saved; setSession(saved) }
      }
      void serviceDesktopVaultSessionRequests({
        isUnlocked,
        entries: shownEntriesRef.current, appAccess, canUseReference, narrow: extensionNarrow, isCurrent,
        readTrustedKeys: () => readLocalTrustedExtensionKeys(current, deviceId),
        rememberTrustedKey: async (id, fingerprint) => {
          await savingEntry.inBackground(async () => {
            const live = sessionRef.current
            if (!live || !isUnlocked() || activeSyncConflictRef.current) return
            keep(live, await rememberLocalTrustedExtensionKey(live, deviceId, id, fingerprint, new AbortController().signal))
          })
        },
        signingKey: async (create) => {
          const live = sessionRef.current
          if (!live || !isUnlocked()) return null
          let stored = await readLocalDesktopSigningKey(live, deviceId)
          if (!stored && create && !activeSyncConflictRef.current) {
            stored = await savingEntry.inBackground(async () => {
              const latest = sessionRef.current
              if (!latest || !isUnlocked() || activeSyncConflictRef.current) return null
              const made = await ensureLocalDesktopSigningKey(latest, deviceId, new AbortController().signal)
              keep(latest, made.session)
              return made.key
            })
          }
          return stored ? { publicKey: stored.publicKey, privateKey: await importDesktopSigningKey(stored) } : null
        },
        onOutdatedExtension: () => setNotice(t('ブラウザの鍵ハブ拡張が古いため、解錠を渡していません。拡張を新しくしてから、拡張の設定で「デスクトップとつなぐ」を押してください。')),
      }).catch(() => undefined)
    }
    poll()
    const timer = window.setInterval(poll, 500)
    return () => { lifetime.abort(); window.clearInterval(timer) }
  }, [appAccess, appState, canUseReference, extensionNarrow, savingEntry])
  useEffect(() => {
    if (!isTauri()) return
    let active = true
    let unlisten: (() => void) | undefined
    void listen('codeworks-observe-status', queueObservation).then((stop) => { if (active) unlisten = stop; else stop() })
    const refresh = () => { void invoke<string | null>('sender_error').then((error) => { if (active) setSenderError(error) }).catch(() => undefined) }
    refresh()
    const timer = window.setInterval(refresh, 2000)
    return () => { active = false; unlisten?.(); window.clearInterval(timer) }
  }, [queueObservation])
  useEffect(() => {
    const connected = () => { setOnline(true); setSyncTrigger((value) => value + 1) }
    const disconnected = () => setOnline(false)
    const focused = () => setSyncTrigger((value) => value + 1)
    window.addEventListener('online', connected); window.addEventListener('offline', disconnected); window.addEventListener('focus', focused)
    return () => { window.removeEventListener('online', connected); window.removeEventListener('offline', disconnected); window.removeEventListener('focus', focused) }
  }, [])
  useEffect(() => {
    if (!isTauri()) return
    let active = true
    let unlisten: (() => void) | undefined
    void listen('passkey-pipe-unsafe', () => {
      if (active) setNotice(t('入れ先の権限が安全でないため、ブラウザーの通常の道を使います'))
    }).then(stop => { if (active) unlisten = stop; else stop() })
    return () => { active = false; unlisten?.() }
  }, [t])
  useEffect(() => { if (!notice) return; const timer = window.setTimeout(() => setNotice(''), noticeDuration(notice)); return () => window.clearTimeout(timer) }, [notice])
  useEffect(() => {
    if (!trashUndo) return
    const timer = window.setTimeout(() => setTrashUndo(null), 8000)
    return () => window.clearTimeout(timer)
  }, [trashUndo])
  // Checked whenever the list or the vault changes while unlocked: a breach not yet told raises the window at once.
  const breachList = siteBreaches.list
  const auditAttentionCount = useMemo(() => {
    const key = (space: SpaceKind, id: string) => space + '/' + id
    const indexed = new Map(usableEntries.map(entry => [key(entry.space, entry.id), entry]))
    const flagged = new Set<string>()
    const flag = (row: { space: SpaceKind; id: string }, kind: AuditKind) => {
      const entryKey = key(row.space, row.id)
      const entry = indexed.get(entryKey)
      if (entry && !isAuditIgnored(entry, kind)) flagged.add(entryKey)
    }
    for (const row of buildSiteBreachAudit(usableEntries, breachList?.breaches ?? [])) flag(row, 'site-breach')
    for (const row of buildDateExpiryAudit(usableEntries).rows) {
      if (row.state === 'expired') flag(row, 'expiry')
    }
    for (const row of buildPasswordAudit(usableEntries)) {
      if (row.reuseCount) flag(row, 'reused')
      if (row.strength === 'weak') flag(row, 'weak')
    }
    return flagged.size
  }, [usableEntries, breachList])

  useEffect(() => {
    if (appState !== 'unlocked' || !breachAlertOn || !breachList) return
    const pending = pendingBreachAlerts(buildSiteBreachAudit(usableEntries, breachList.breaches), breachTold.current)
    if (!pending.length) return
    for (const key of breachAlertKeys(pending)) breachTold.current.add(key)
    setBreachAlert(previous => previous ? [...previous.filter(row => !pending.some(next => next.space === row.space && next.id === row.id)), ...pending] : pending)
  }, [appState, breachAlertOn, breachList, usableEntries])
  /** Shows one login in its space, closing whatever window led there (security screen, breach alert). */
  const openLogin = (targetSpace: SpaceKind, id: string) => {
    const target = entries.find(item => item.space === targetSpace && item.id === id && item.kind === 'login')
    if (!target) return
    setSpace(targetSpace); setSearch(''); setDialog(null)
    applySelection(selectionAfterListChoice(id, target.kind, target.parentId))
  }
  useEffect(() => {
    const tauri = isTauri()
    console.info('[KagiHub] app handoff lifecycle', { appState, tauri })
    if (tauri) {
      const generation = ++appHandoffSessionGeneration.current
      void invoke('app_handoff_set_vault_unlocked', { unlocked: appState === 'unlocked', generation })
        .then(() => console.info('[KagiHub] vault unlocked state accepted', { unlocked: appState === 'unlocked', generation }))
        .then(reportVaultHolder)
        .catch(() => console.error('[KagiHub] vault unlocked state invoke failed'))
    }
    if (!tauri || appState !== 'unlocked') {
      setAppHandoffSelections([])
      return
    }
    // The broker forgets the report after 30 s, so a desktop that exits does not leave "open" behind.
    const holderTimer = window.setInterval(reportVaultHolder, VAULT_HOLDER_REPORT_MS)
    const installLifetime = new AbortController()
    console.info('[KagiHub] starting desktop app handoff pump')
    const hostPins = new WeakMap<VaultSession['personal']['envelope'], {
      ready: Promise<void>
      pins: readonly InstallHostPin[] | null
    }>()
    const loadHostPins = (current: VaultSession) => {
      const envelope = current.personal.envelope
      const cached = hostPins.get(envelope)
      if (cached) return cached
      const next = { pins: null as readonly InstallHostPin[] | null, ready: Promise.resolve() }
      next.ready = readLocalAppAccess(current).then(access => {
        next.pins = access.installHostPins ?? []
      }).catch(() => undefined)
      hostPins.set(envelope, next)
      return next
    }
    const pump = startDesktopAppHandoffPump({
      // Handing a value to a paired desktop app shows it to whoever runs that app: fill-only items stay out.
      entries: () => entriesForAppHandoff(shownEntriesRef.current, canWriteSharedRef.current),
      grants: () => sessionRef.current && !activeSyncConflictRef.current && appAccessWrites.current.pending === 0
        ? appAccessRef.current.grants : [],
      installHostPins: () => sessionRef.current && !activeSyncConflictRef.current && appAccessWrites.current.pending === 0
        ? loadHostPins(sessionRef.current).pins : null,
      saveInstallHostPin: async (pin, stillValid) => {
        await updateAppAccess((state) => {
          if (!stillValid()) throw new Error('SSH installation selection changed')
          const pins = state.installHostPins ?? []
          const current = installHostPinHeads(pins, pin.destination)
          if (current.length !== pin.replaces.length || current.some((head, index) => head.id !== pin.replaces[index])) {
            throw new Error('SSH host pin changed')
          }
          return { ...state, installHostPins: [...pins, pin] }
        })
        const current = sessionRef.current
        if (current) await loadHostPins(current).ready
      },
      prepareInstallKey: (pin, stillValid) => {
        const queue = appAccessWrites.current
        const identity = sessionRef.current?.identity
        queue.pending += 1
        return savingEntry.inBackground(async () => {
          const current = sessionRef.current
          if (!current || current.identity !== identity || activeSyncConflictRef.current || !stillValid()) {
            throw new Error('SSH installation selection changed')
          }
          const saved = await ensureLocalInstallClientKey(current, pin, installLifetime.signal)
          if (sessionRef.current !== current) throw new Error('Vault changed')
          if (saved.session !== current) {
            sessionRef.current = saved.session
            setSession(saved.session)
          }
          const key = await readLocalInstallClientKey(saved.session, pin)
          if (!key || sessionRef.current !== saved.session || activeSyncConflictRef.current || !stillValid()) {
            throw new Error('SSH installation selection changed')
          }
          return key
        }).finally(() => { queue.pending -= 1 })
      },
      canUseReference,
      confirmApproval: async (requireHello) => {
        const current = sessionRef.current
        if (!current) return false
        if (!windowsHelloEnabled || windowsHelloAvailability === 'unavailable') {
          if (requireHello) setNotice(t('SSH ホスト鍵を固定するには Windows Hello を設定してください。'))
          return !requireHello
        }
        if (!windowsHelloTarget) return false
        const verified = await confirmWithWindowsHello(windowsHelloTarget, (userKek) =>
          verifyUserKekForEnvelope(userKek, current.shared.envelope, current.identity.userId))
        return verified && sessionRef.current === current
      },
      signMessage: async (request) => {
        const current = sessionRef.current
        if (!current) throw new Error('APP_SIGNATURE_VAULT_LOCKED')
        return signAppMessage({ ...request, personalDek: current.personal.dek, now: Date.now() })
      },
      onDelivery: async (records) => {
        try {
          const deviceId = await readBoundDeviceId(indexedDbDeviceLocalStore) ?? 'desktop-local'
          await updateAppAccess((state, items) => applyExtensionRecords(state, records, { entries: items, deviceId }).state)
        } catch {
          setNotice(t('項目を渡しましたが、許可と履歴を保存できませんでした。'))
        }
      },
      onNotice: setNotice,
      onSelectionRequired: (selection) => setAppHandoffSelections((current) => {
        const index = current.findIndex((item) => item.handoffId === selection.handoffId)
        if (index < 0) return [...current, selection]
        const updated = [...current]
        updated[index] = selection
        return updated
      }),
    })
    desktopAppHandoffPumpRef.current = pump
    return () => {
      window.clearInterval(holderTimer)
      installLifetime.abort()
      pump.stop()
      if (desktopAppHandoffPumpRef.current === pump) desktopAppHandoffPumpRef.current = null
    }
  }, [appState, canUseReference, savingEntry, updateAppAccess, windowsHelloAvailability, windowsHelloEnabled, windowsHelloTarget])
  useEffect(() => {
    if (!isTauri() || appState !== 'unlocked') {
      setProbeApproval(null)
      return
    }
    let active = true
    let timer: number | undefined
    let shownProblem = ''
    const poll = async () => {
      try {
        const pending = await pendingDesktopProbe((problem) => {
          // The poll repeats every two seconds; say each problem once.
          if (!active || problem === shownProblem) return
          shownProblem = problem
          setNotice(problem)
        })
        if (active && !probeInFlight.current) setProbeApproval(pending)
      } catch {
        if (active && !probeInFlight.current) setProbeApproval(null)
      } finally {
        if (active) timer = window.setTimeout(() => void poll(), 2000)
      }
    }
    void poll()
    return () => { active = false; window.clearTimeout(timer) }
  }, [appState])
  useEffect(() => {
    // A local app's first pairing (e.g. the kv CLI) is approved by a person. Until 12-06 only the extension popup
    // showed it, so a desktop-only person never saw the request and kv ended in APPROVAL_TIMEOUT.
    if (!isTauri() || appState !== 'unlocked') {
      setAppPairing(null)
      return
    }
    let active = true
    const poll = () => pendingDesktopAppPairings().then((pending) => {
      if (!active) return
      setAppPairing((current) => pending.find((item) => item.pairingId === current?.pairingId) ?? pending[0] ?? null)
    }).catch(() => undefined)
    void poll()
    const timer = window.setInterval(() => void poll(), 1000)
    return () => { active = false; window.clearInterval(timer) }
  }, [appState])
  const answerAppPairing = async (pairing: PendingAppPairing, approve: boolean) => {
    setAppPairingBusy(true)
    try {
      const approved = await decideDesktopAppPairing(pairing.pairingId, approve)
      setNotice(approved ? t('アプリの接続を許可しました') : t('アプリの接続を拒否しました'))
    } catch {
      setNotice(t('アプリの接続の許可を送れませんでした。アプリからもう一度要求してください。'))
    } finally {
      setAppPairing((current) => current?.pairingId === pairing.pairingId ? null : current)
      setAppPairingBusy(false)
    }
  }
  useEffect(() => {
    const timers = appHandoffSelections.map((selection) => window.setTimeout(() => {
      setAppHandoffSelections((current) => current.filter((item) => item.handoffId !== selection.handoffId))
      setNotice(t('アプリからの要求が時間切れになりました。もう一度要求してください。'))
    }, Math.max(0, selection.expiresAt - Date.now())))
    return () => timers.forEach((timer) => window.clearTimeout(timer))
  }, [appHandoffSelections])
  useEffect(() => {
    if (appState !== 'unlocked' || captureQueuePaused || !getBrowserExtensionId()) return
    let active = true
    const syncAndAttach = () => {
      const currentId = getBrowserExtensionId()
      // React may run this after a lock that came between the paint and this effect. The entries here are still the
      // unlocked ones, so sending them would unlock the extension again right after it was locked.
      if (!currentId || !sessionRef.current) return Promise.resolve()
      return syncBrowserExtension(shownEntries, currentId, appAccess, undefined, canUseReference, extensionNarrow).then(() => {
      if (active && sessionRef.current && getBrowserExtensionId() === currentId) setCaptureExtensionId(currentId)
      // Items shared as autofill-only are carried still sealed to the extension's key. If they cannot be fetched,
      // send an empty list rather than leaving the previous ones.
      const current = sessionRef.current
      if (current) void collectUseOnlyBrowserItems(current).catch(() => []).then((items) => {
        if (active && sessionRef.current === current) return sendUseOnlyCatalog(items, currentId)
      }).catch(() => undefined)
      }).catch(() => { if (active) setNotice(t('ブラウザ拡張は未接続です')) })
    }
    void syncAndAttach()
    const timer = window.setInterval(() => void syncAndAttach(), 10 * 60 * 1000)
    return () => { active = false; window.clearInterval(timer) }
  }, [appState, appAccess, canUseReference, shownEntries, extensionNarrow, captureExtensionId, captureQueuePaused, equivalentDomains])
  useEffect(() => {
    // A share sent while this vault stays open must reach the extension without waiting for the next unlock.
    if (appState !== 'unlocked' || captureQueuePaused || !captureExtensionId) return
    let active = true
    let running = false
    const refresh = () => {
      const current = sessionRef.current
      const currentId = getBrowserExtensionId()
      if (running || !current || !currentId) return
      running = true
      void collectUseOnlyBrowserItems(current).catch(() => []).then((items) => {
        if (active && sessionRef.current === current && getBrowserExtensionId() === currentId) return sendUseOnlyCatalog(items, currentId)
      }).catch(() => undefined).finally(() => { running = false })
    }
    const timer = window.setInterval(refresh, 30_000)
    return () => { active = false; window.clearInterval(timer) }
  }, [appState, captureQueuePaused, captureExtensionId])
  // Noted actions (copies, unlock, export ...) are written into the personal activity log shortly after
  // they happen. While another save is under way the flush waits: that save writes them itself.
  useEffect(() => {
    if (appState !== 'unlocked') return
    let active = true
    let timer: number | undefined
    const schedule = () => { window.clearTimeout(timer); timer = window.setTimeout(() => void flush(), 1500) }
    const flush = async () => {
      if (!active || !sessionRef.current) return
      if (isLocalSaveInFlight()) { schedule(); return }
      try {
        await savingEntry.inBackground(async () => {
          const current = sessionRef.current
          if (!active || !current) return
          const saved = await flushLocalActivity(entriesRef.current, current)
          if (!saved || !active || sessionRef.current !== current) return
          sessionRef.current = saved
          setSession(saved)
        })
      } catch { /* the rows keep waiting; the next save of the vault writes them */ }
    }
    const stop = onActivityNoted(schedule)
    schedule()
    return () => { active = false; stop(); window.clearTimeout(timer) }
  }, [appState, savingEntry])
  useEffect(() => {
    if (appState !== 'unlocked' || !captureExtensionId) return
    const lifetime = new AbortController()
    let running = false
    const pull = async () => {
      if (running || !sessionRef.current || activeSyncConflictRef.current || getBrowserExtensionId() !== captureExtensionId) return
      running = true
      try {
        const queue = await pullExtensionQueue(captureExtensionId)
        if (!queue || lifetime.signal.aborted) return
        const saved = await savingEntry.inBackground(async () => {
          const session = sessionRef.current, before = entriesRef.current
          if (!session || lifetime.signal.aborted || activeSyncConflictRef.current) return null
          const next = await persistExtensionQueue({ session, entries: before }, space, captureExtensionId, lifetime.signal, queue)
          if (!next || lifetime.signal.aborted || sessionRef.current !== session || entriesRef.current !== before) return null
          sessionRef.current = next.session; entriesRef.current = next.entries
          setSession(next.session); setEntries(next.entries); setAppAccess(next.appAccess)
          return next
        })
        if (!saved) return
        await saved.acknowledge()
        if (!lifetime.signal.aborted && saved.notice) setNotice(saved.notice)
      } catch (error) {
        if (!lifetime.signal.aborted && error instanceof LocalVaultWriteConflict) {
          setCaptureQueuePaused(true)
          setCaptureExtensionId('')
          setNotice(t('別の画面で金庫が更新されました。施錠して再解錠すると拡張の記録を取り込み直せます。'))
        } else if (!lifetime.signal.aborted) setNotice(t('拡張の記録の取り込みを完了できませんでした。次回もう一度試します。'))
      } finally { running = false }
    }
    void pull()
    const timer = window.setInterval(() => void pull(), 30_000)
    return () => { lifetime.abort(); window.clearInterval(timer) }
  }, [appState, captureExtensionId, savingEntry, setAppAccess, space])
  useEffect(() => {
    if (appState !== 'unlocked') return
    const run = async () => {
      const currentSession = sessionRef.current
      // One at a time across restarts of this effect: every focus restarts it, and a second run from
      // the same session would send the same change again.
      if (!currentSession || runningSyncSession.current === currentSession || activeSyncConflictRef.current) return
      runningSyncSession.current = currentSession
      let changedMeanwhile = false
      setSyncState('syncing'); setSyncLabel(tKey('同期状態を確認中'))
      try {
        const result = await synchronizeVault(currentSession)
        // The result is already stored, so the open vault has to take it in even if the effect restarted.
        if (sessionRef.current === currentSession) applySyncResult(result)
        else changedMeanwhile = true
      }
      finally { if (runningSyncSession.current === currentSession) runningSyncSession.current = null }
      // This window saved during the synchronization: go again from what is open now, not in 30 seconds.
      if (changedMeanwhile) void run()
    }
    void run()
    const timer = window.setInterval(() => void run(), 30_000)
    return () => window.clearInterval(timer)
  }, [appState, applySyncResult, syncTrigger])
  useEffect(() => () => { activeSyncConflictRef.current = null }, [])
  useEffect(() => {
    if (appState !== 'unlocked') return
    let alive = true
    autoLockActivity.current.mark()
    autoLockDeferredSince.current = null
    const markActivity = (event?: Event) => {
      autoLockActivity.current.mark()
      const target = event?.target
      if (target instanceof HTMLInputElement && target.type === 'file') nativeFileDialogOpen.current = true
    }
    const checkDue = () => {
      if (document.visibilityState !== 'visible') return
      if (!autoLockActivity.current.isDue(autoLockMinutes)) { autoLockDeferredSince.current = null; return }
      // Idle time cannot tell "nobody is here" from "the person is at the popup answering the
      // question this vault raised". A request waiting for an answer holds the deadline open,
      // up to the cap in autoLockDeferral.
      void handoffWaitingCount().then((waiting) => {
        if (!alive || !sessionRef.current || !autoLockActivity.current.isDue(autoLockMinutes)) return
        const approvals = signingPump.current?.isConfirmingApproval() ? 1 : 0
        const decision = autoLockDeferral(waiting + approvals, autoLockDeferredSince.current, Date.now())
        autoLockDeferredSince.current = decision.deferredSince
        if (decision.lock) lockVaultForInactivity()
      }, () => { if (alive && sessionRef.current && autoLockActivity.current.isDue(autoLockMinutes)) lockVaultForInactivity() })
    }
    const returnToPage = () => {
      if (nativeFileDialogOpen.current) {
        nativeFileDialogOpen.current = false
        markActivity()
        return
      }
      checkDue()
    }
    const visibilityChanged = () => { if (document.visibilityState === 'visible') returnToPage() }
    const activityEvents = ['pointerdown', 'click', 'keydown', 'touchstart', 'input', 'change'] as const
    activityEvents.forEach((name) => window.addEventListener(name, markActivity, { capture: true, passive: true }))
    window.addEventListener('focus', returnToPage)
    document.addEventListener('visibilitychange', visibilityChanged)
    const timer = window.setInterval(checkDue, 5_000)
    return () => {
      alive = false
      activityEvents.forEach((name) => window.removeEventListener(name, markActivity, { capture: true }))
      window.removeEventListener('focus', returnToPage)
      document.removeEventListener('visibilitychange', visibilityChanged)
      window.clearInterval(timer)
    }
  }, [appState, autoLockMinutes, lockVaultForInactivity])
  useEffect(() => {
    if (!isTauri()) return
    const checkDeadline = () => { signingWithinDeadline() }
    const timer = window.setInterval(checkDeadline, 5_000)
    document.addEventListener('visibilitychange', checkDeadline)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', checkDeadline)
    }
  }, [signingWithinDeadline])
  useEffect(() => {
    if (!isTauri()) return
    let active = true
    let unlisten: (() => void) | undefined
    void listen<string>(OS_LOCK_EVENT, (event) => {
      if (active) respondToOsLock(event.payload, lockWithComputer, lockVault, stopSigning)
    })
      .then((stop) => { if (active) unlisten = stop; else stop() })
    return () => { active = false; unlisten?.() }
  }, [lockWithComputer, lockVault, stopSigning])
  useEffect(() => {
    if (!isTauri()) return
    let active = true
    let unlisten: (() => void) | undefined
    void listen<number>(OS_SUSPEND_EVENT, ({ payload: id }) => {
      if (!active) return
      respondToOsLock('suspending', lockWithComputer, lockVault, stopSigning)
      void invoke('acknowledge_suspend', { id }).catch(() => undefined)
    }).then((stop) => { if (active) unlisten = stop; else stop() })
    return () => { active = false; unlisten?.() }
  }, [lockWithComputer, lockVault, stopSigning])
  useEffect(() => {
    if (appState !== 'unlocked' || !isTauri()) return
    let active = true
    const stops: (() => void)[] = []
    const lockFor = (reason: 'minimize' | 'tray') => {
      if (!active) return
      let settings
      try { settings = readQuickAccessSettings() } catch { settings = DEFAULT_QUICK_ACCESS_SETTINGS }
      if ((reason === 'minimize' && settings.lockOnMinimize) || (reason === 'tray' && settings.lockOnTray)) lockVault()
    }
    void listen(WINDOW_MINIMIZED_EVENT, () => lockFor('minimize')).then(stop => { if (active) stops.push(stop); else stop() })
    void listen(WINDOW_TO_TRAY_EVENT, () => lockFor('tray')).then(stop => { if (active) stops.push(stop); else stop() })
    return () => { active = false; stops.forEach(stop => stop()) }
  }, [appState, lockVault])

  const spaceEntries = useMemo(() => viewEntries.filter((entry) => entry.space === space), [viewEntries, space])
  const activeSpaceEntries = useMemo(() => activeVaultEntries(spaceEntries), [spaceEntries])
  const activeEntries = useMemo(() => activeVaultEntries(viewEntries), [viewEntries])
  const managedTags = useMemo(() => collectEntryTags(spaceEntries), [spaceEntries])
  // Tags come from the items on show, so an archived item's tag does not linger in the filter.
  const tags = useMemo(() => collectEntryTags(activeSpaceEntries), [activeSpaceEntries])
  // Nested tags ("parent/child"): a parent known only by its children can be chosen too, and shows their items.
  const tagTree = useMemo(() => buildTagTree(activeSpaceEntries), [activeSpaceEntries])
  const activeTag = archiveView || !selectedTag ? null : findTagNode(tagTree, selectedTag)?.path ?? null
  const tagHex = (tag: string) => tagColorOf(tagColors, space, tag)?.hex
  const taggedEntries = useMemo(() => filterEntriesByTag(activeSpaceEntries, activeTag), [activeTag, activeSpaceEntries])
  useEffect(() => {
    if (!archiveView && selectedTag !== activeTag) setSelectedTag(activeTag)
  }, [activeTag, archiveView, selectedTag])
  const tree = useMemo(() => buildTree(activeSpaceEntries), [activeSpaceEntries])
  const selected = spaceEntries.find((entry) => entry.id === selectedId)
  const detail = spaceEntries.find((entry) => entry.id === detailId)
  useEffect(() => {
    // When the earliest pass runs out, the detail hides the values again and the extension is re-synced without it.
    const next = repromptGrants.current.nextExpiry()
    if (next === undefined) return
    const timer = window.setTimeout(() => { repromptGrants.current.prune(); setRepromptRevision((value) => value + 1) }, Math.max(0, next - Date.now()) + 50)
    return () => window.clearTimeout(timer)
  }, [repromptRevision])
  /** Runs `then` at once for an unmarked or confirmed item; otherwise asks first and runs it after the check. */
  const withReprompt = (entry: VaultEntry, then: () => void) => {
    if (repromptGrants.current.isConfirmed(entry)) { then(); return }
    setRepromptRequest({ entry, then })
  }
  const passReprompt = (request: { entry: VaultEntry; then: () => void }) => {
    repromptGrants.current.grant(request.entry)
    setRepromptRevision((value) => value + 1)
    setRepromptRequest(null)
    request.then()
  }
  const probeEntry = probeApproval && (
    'url' in probeApproval || 'program' in probeApproval ? registeredHttpsProbeEntry : registeredSshProbeEntry
  )(shownEntries, probeApproval.entryId)
  const answerProbe = (approval: DesktopProbeApproval, approve: boolean) => {
    const request = approval.requests[0]
    const generation = appHandoffSessionGeneration.current
    const currentSession = sessionRef.current
    if (!request || !currentSession || request.expiresAt <= Date.now() || probeInFlight.current) return
    const https = 'url' in approval
    const env = 'program' in approval
    const registeredEntry = https || env ? registeredHttpsProbeEntry : registeredSshProbeEntry
    const readSecret = env
      ? (entry: VaultEntry) => registeredEnvProbeValue(entry, approval.environmentName)
      : https ? registeredHttpsProbeToken : registeredSshProbePassphrase
    const entry = approve ? registeredEntry(shownEntriesRef.current, approval.entryId) : undefined
    if (approve && (!entry || entry !== probeEntry)) return

    const submit = async () => {
      if (probeInFlight.current || sessionRef.current !== currentSession
        || appHandoffSessionGeneration.current !== generation || request.expiresAt <= Date.now()) return
      if (entry && registeredEntry(shownEntriesRef.current, approval.entryId) !== entry) return
      const secret = entry ? readSecret(entry) : null
      if (approve && !secret) {
        setNotice(env ? t('登録した項目に指定の環境変数の値がありません')
          : https ? t('登録した項目に HTTPS の認証トークンがありません') : t('登録した項目に SSH の合言葉がありません'))
        return
      }
      probeInFlight.current = request.requestHandle
      setProbeBusy(true)
      try {
        await decideDesktopProbe(approval, request.requestHandle, generation, secret ?? null)
        setProbeApproval(null)
      } catch {
        if (sessionRef.current === currentSession) setNotice(
          env ? t('固定コマンドの実行を確定できませんでした')
            : https ? t('HTTPS の接続試験を確定できませんでした') : t('SSH の接続試験を確定できませんでした'),
        )
      } finally {
        probeInFlight.current = null
        setProbeBusy(false)
      }
    }
    if (entry) withReprompt(entry, () => void submit())
    else void submit()
  }
  const detailSecretsHidden = Boolean(detail && hidesFillOnlySecrets(detail, canWriteShared))
  const searchTerms = useMemo(() => parseSearchQuery(search), [search])
  const showPersonalVaultStart = space === 'personal' && spaceEntries.length === 0 && !archiveView && !search.trim() && !travelMode
  const allItems = useMemo(() => activeSpaceEntries.filter(entry => entry.kind !== 'group'), [activeSpaceEntries])
  const favoriteItems = useMemo(() => allItems.filter(entry => entry.favorite), [allItems])
  const archivedEntries = useMemo(() => spaceEntries.filter(entry => entry.archived), [spaceEntries])
  const selectedCollection = archiveView || searchTerms.length || activeTag || selected ? null
    : showFavorites && favoriteItems.length ? 'favorites' : 'all'
  useEffect(() => {
    if (showFavorites && favoriteItems.length === 0) setShowFavorites(false)
  }, [showFavorites, favoriteItems.length])
  const references = !archiveView && searchTerms.length === 0 && !activeTag && selected?.kind === 'group' ? referenceEntries(activeSpaceEntries, selected.id) : []
  const visibleEntries = useMemo(() => {
    if (archiveView) {
      return sortEntries(searchTerms.length > 0 ? filterEntriesBySearch(archivedEntries, searchTerms, spaceEntries) : archivedEntries, entrySort, recentUse)
    }
    if (searchTerms.length || activeTag) return sortEntries(searchTerms.length ? filterEntriesBySearch(taggedEntries, searchTerms, activeSpaceEntries) : taggedEntries, entrySort, recentUse)
    if (selectedCollection) return sortEntries(selectedCollection === 'favorites' ? favoriteItems : allItems, entrySort, recentUse)
    const parentId = selected?.kind === 'group' ? selected.id : selected?.parentId ?? null
    return sortEntries(taggedEntries.filter((entry) => entry.parentId === parentId), entrySort, recentUse)
  }, [activeSpaceEntries, activeTag, allItems, archiveView, archivedEntries, entrySort, favoriteItems, recentUse, searchTerms, selected, selectedCollection, spaceEntries, taggedEntries])
  const vaultName = space === 'shared' ? t('共有の金庫') : t('個人の金庫')
  const listHeading = archiveView ? t('アーカイブ') : selected ? (selected.kind === 'group' ? selected.title : getEntryPath(activeSpaceEntries, selected.id).at(-2)?.title ?? vaultName)
    : selectedCollection === 'favorites' ? t('お気に入り') : t('すべての項目')
  const breadcrumbs = selected && !archiveView ? getEntryPath(activeSpaceEntries, selected.id) : []
  const [historyLimits, setHistoryLimits] = useState<Record<SpaceKind, EntryHistoryLimit> | null>(null)
  useEffect(() => {
    if ((dialog !== 'security' && dialog !== 'share-link-settings' && dialog !== 'entry-history-settings') || !session) return
    let live = true
    void Promise.all([readLocalEntryHistoryLimit('personal', session), readLocalEntryHistoryLimit('shared', session)])
      .then(([personal, shared]) => { if (live) setHistoryLimits({ personal, shared }) })
      .catch(() => { if (live) setHistoryLimits(null) })
    return () => { live = false }
  }, [dialog, session])
  const historySession = () => {
    const current = sessionRef.current
    if (!current || savingEntry.current || activeSyncConflictRef.current) throw new Error(t('同期または保存が終わってから、もう一度お試しください。'))
    return current
  }
  const entryHistoryControl: EntryHistoryLimitControl | undefined = session && historyLimits ? {
    spaces: [
      { space: 'personal', limit: historyLimits.personal, canWrite: true },
      { space: 'shared', limit: historyLimits.shared, canWrite: canWriteShared },
    ],
    onChange: async (target, limit) => {
      while (savingEntry.waiting) await savingEntry.turn
      const current = historySession()
      savingEntry.current = true
      try {
        const saved = await saveLocalEntryHistoryLimit(entriesRef.current, current, target, limit)
        if (sessionRef.current !== current) throw new Error(t('金庫が更新されました。'))
        sessionRef.current = saved
        setSession(saved)
      } finally { savingEntry.current = false }
      setHistoryLimits((previous) => previous ? { ...previous, [target]: limit } : previous)
    },
    onCountOverLimit: (target) => countLocalEntryHistoryOverLimit(target, historySession()),
    onTrim: async (target) => {
      while (savingEntry.waiting) await savingEntry.turn
      const current = historySession()
      savingEntry.current = true
      try {
        const result = await trimLocalEntryHistory(target, current)
        if (sessionRef.current !== current) throw new Error(t('金庫が更新されました。'))
        sessionRef.current = result.session
        setSession(result.session)
        return result.removed
      } finally { savingEntry.current = false }
    },
  } : undefined
  const saveManagedTags = async (source: string, nextName?: string) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || savingEntry.current || activeSyncConflictRef.current) throw new Error(t('同期または保存が終わってから、もう一度お試しください。'))
    if (space === 'shared' && !canWriteShared) throw new Error(t('共有のタグを変える権限がありません。'))
    const now = new Date().toISOString()
    const renamed = nextName === undefined ? null : renameEntryTag(before, space, source, nextName, now)
    const result = renamed ?? removeEntryTag(before, space, source, now)
    if (result.changed === 0) throw new Error(t('タグが変更されました。開き直してください。'))
    savingEntry.current = true
    try {
      // The colors follow the rename (children too) in the same save; a removed tag loses its color.
      const colorsBefore = await readLocalTagColors(current)
      const colors = renamed ? renameTagColors(colorsBefore, space, source, renamed.label) : removeTagColor(colorsBefore, space, source)
      const saved = await saveLocalVault(result.entries, current, undefined, colors === colorsBefore ? undefined : tagColorsSettings(colors))
      if (sessionRef.current !== current || entriesRef.current !== before) throw new Error(t('金庫が更新されました。開き直してください。'))
      sessionRef.current = saved; entriesRef.current = result.entries
      setSession(saved); setEntries(result.entries); setTagColors(colors)
      if (renamed && selectedTag && tagWithin(selectedTag, source)) {
        setSelectedTag(renamedTagPath(selectedTag, source, renamed.label))
      } else if (!renamed && selectedTag && normalizeEntryTag(selectedTag) === normalizeEntryTag(source)) {
        setSelectedTag(null)
      }
      setNotice(nextName === undefined ? t('{changed}件の項目からタグを外しました', { changed: result.changed }) : t('{changed}件の項目のタグを変えました', { changed: result.changed }))
    } catch (cause) {
      if (cause instanceof LocalVaultWriteConflict) throw new Error(t('別の画面で金庫が更新されました。開き直してください。'))
      throw cause
    } finally { savingEntry.current = false }
  }
  const reconciledListSelection = useMemo(
    () => reconcileListSelection(listSelection, visibleEntries.map(entry => entry.id)),
    [listSelection, visibleEntries],
  )
  const selectedListIds = useMemo(() => new Set(reconciledListSelection.ids), [reconciledListSelection.ids])
  const bulkEntries = useMemo(() => spaceEntries.filter(entry => selectedListIds.has(entry.id)), [selectedListIds, spaceEntries])
  useEffect(() => {
    if (bulkEntries.length > 1) setOpenQuickActionGroup(null)
  }, [bulkEntries.length])
  const bulkGroups = useMemo(() => spaceEntries.filter(candidate => {
    if (candidate.kind !== 'group' || selectedListIds.has(candidate.id)) return false
    return !bulkEntries.some(entry => entry.kind === 'group' && getEntryPath(spaceEntries, candidate.id).some(parent => parent.id === entry.id))
  }).map(entry => ({ id: entry.id, title: displayPath(spaceEntries, entry.id) })), [bulkEntries, selectedListIds, spaceEntries])
  const bulkTags = useMemo(() => [...new Set(bulkEntries.flatMap(entry => entry.tags))].sort((a, b) => a.localeCompare(b, getLocale())), [bulkEntries])

  useEffect(() => {
    if (reconciledListSelection === listSelection) return
    const bulkSelectionEnded = listSelection.ids.length > 1 && reconciledListSelection.ids.length <= 1
    setListSelection(reconciledListSelection)
    if (bulkSelectionEnded) focusList()
  }, [focusList, listSelection, reconciledListSelection])

  const switchSpace = (next: SpaceKind) => {
    setSpace(next); setSelectedId(null); setShowFavorites(false); setDetailId(null); setSearch(''); setSelectedTag(null); setArchiveView(false); setListSelection({ ids: [], anchorId: null }); setMobileView('list')
  }
  const chooseCollection = (collection: 'all' | 'favorites' | 'archive') => {
    setSelectedId(null); setDetailId(null); setSearch(''); setSelectedTag(null); setArchiveView(collection === 'archive')
    setShowFavorites(collection === 'favorites'); setListSelection({ ids: [], anchorId: null }); setMobileView('list')
  }
  const chooseTag = (tag: string) => {
    // A tag pressed in an archived item's detail means "show me the live items with this tag".
    setArchiveView(false)
    setListSelection({ ids: [], anchorId: null })
    // Choosing the tag on show again clears it; "a / b" and "a/b" are the same tag.
    setSelectedTag(current => current && tagPathKey(current) === tagPathKey(tag) ? null : tag.trim())
  }
  /** A color of the item palette for a tag, or none; kept in the personal document only. */
  const changeTagColor = async (tag: string, color: string | null) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || savingEntry.current || activeSyncConflictRef.current) throw new Error(t('同期または保存が終わってから、もう一度お試しください。'))
    savingEntry.current = true
    try {
      const next = setTagColor(await readLocalTagColors(current), space, tag, color)
      const result = await saveLocalTagColors(before, current, next)
      if (sessionRef.current !== current) throw new Error(t('金庫が更新されました。開き直してください。'))
      sessionRef.current = result.session
      setSession(result.session); setTagColors(result.colors)
    } catch (cause) {
      if (cause instanceof LocalVaultWriteConflict) throw new Error(t('別の画面で金庫が更新されました。開き直してください。'))
      throw cause
    } finally { savingEntry.current = false }
  }
  const applySelection = (next: PaneSelection) => {
    setSelectedId(next.selectedId); setDetailId(next.detailId); setMobileView(next.mobileView)
  }
  const chooseTree = (id: string) => {
    setArchiveView(false); setShowFavorites(false); setListSelection({ ids: [], anchorId: null })
    applySelection(selectionAfterTreeChoice(id, entries.find((item) => item.id === id)?.kind))
  }
  // A related item can be archived or hidden by the search, so it is opened directly
  // instead of through the list choice, which ignores ids outside the visible list.
  const openRelated = (id: string) => {
    const view = relatedItemOpenView(viewEntries, space, id)
    const target = view && viewEntries.find(item => item.id === id)
    if (!view || !target) return
    if (view.archiveView !== archiveView) { setArchiveView(view.archiveView); setSearch('') }
    setListSelection({ ids: [], anchorId: null })
    applySelection(selectionAfterListChoice(id, target.kind, selectedId))
  }
  const chooseList = (id: string, modifiers: ListSelectionModifiers) => {
    const visibleIds = visibleEntries.map(entry => entry.id)
    const base = listSelection.ids.length > 0 ? listSelection : {
      ids: detailId && visibleIds.includes(detailId) ? [detailId] : [],
      anchorId: detailId && visibleIds.includes(detailId) ? detailId : null,
    }
    const next = updateListSelection(base, visibleIds, id, modifiers)
    setListSelection(next)
    if (next.ids.length <= 1) {
      const single = next.ids[0]
      if (single) applySelection(selectionAfterListChoice(single, entries.find(item => item.id === single)?.kind, selectedId))
      return
    }
    setMobileView('list')
  }
  const openCreate = useCallback((parentId: string | null) => { setDraftParent(parentId); setEditingId(undefined); setDialog('entry') }, [setDialog])
  useEffect(() => {
    editedFrom.current = dialog === 'entry' && editingId ? entriesRef.current.find(entry => entry.space === space && entry.id === editingId) : undefined
  }, [dialog, editingId, space])
  const saveEntry = async (draft: EntryDraft) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current
    if (!current) return
    if (savingEntry.current) { setNotice(t('金庫の保存中です。')); return }
    if (activeSyncConflictRef.current) { setNotice(t('同期または保存が終わってから、もう一度お試しください。')); return }
    const entries = entriesRef.current
    const original = editingId ? entries.find(entry => entry.space === space && entry.id === editingId) : undefined
    // The dialog was filled from the emptied view: saving it would blank the item, and moving it would expose it.
    if (original && hidesFillOnlySecrets(original, canWriteShared)) { setNotice(t('この項目は入力だけ許されています。変えられるのは共有を書ける人だけです。')); return }
    if (original && changedWhileEditing(editedFrom.current, original)) {
      editedFrom.current = original
      setNotice(t('この項目は、開いている間に別の端末で変更されました。入力した内容で上書きするときは、もう一度保存を押してください。'))
      return
    }
    const plan = planEntrySave(entries, draft, space, draft.space === 'personal' || canWriteShared)
    if ((editingId && draft.id !== editingId) || plan.status === 'missing') { setNotice(t('編集中の項目が変更されました。')); return }
    if (plan.status === 'folder-not-empty') { setNotice(t('中に項目があるフォルダーは、個人と共有の間で移せません。先に中の項目を移してください。')); return }
    if (plan.status !== 'ready') { setNotice(t('移動先に同じIDの項目があります。保存先を確認してください。')); return }
    const { saved, entries: next } = plan
    if (movesFillOnlyOutOfShared(entries, next, canWriteShared)) { setNotice(t('入力だけの項目は個人へ移せません。')); return }
    savingEntry.current = true
    try {
      const committed = await saveLocalEntry(next, current, saved)
      if (sessionRef.current !== current) return
      sessionRef.current = committed; entriesRef.current = next
      setSession(committed); setEntries(next); setSpace(saved.space); setSelectedId(saved.parentId ?? saved.id)
      setDetailId(saved.id); setDialog(null); setNotice(draft.id ? t('変更を端末内に保存しました') : t('新しい項目を登録しました'))
    } catch {
      if (sessionRef.current === current) setNotice(t('保存できませんでした。金庫を開き直し、保存先を確認してください。'))
    } finally {
      savingEntry.current = false
    }
  }
  const changeItemTemplates = async (targetSpace: SpaceKind, records: ItemTemplateRecord[]) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || savingEntry.current || activeSyncConflictRef.current) throw new Error(t('同期または保存が終わってから、型を直してください。'))
    if (targetSpace === 'shared' && !canWriteShared) throw new Error(t('共有の型を直す権限がありません。'))
    savingEntry.current = true
    try {
      const saved = await saveLocalItemTemplateRecords(before, current, targetSpace, records)
      if (sessionRef.current !== current || entriesRef.current !== before) throw new Error(t('金庫が更新されました。開き直してください。'))
      sessionRef.current = saved
      setSession(saved)
      const persisted = await readLocalItemTemplateRecords(targetSpace, saved)
      if (sessionRef.current === saved) setItemTemplates(previous => ({ ...previous, [targetSpace]: persisted }))
    } finally { savingEntry.current = false }
  }
  const changeSpaceProfile = async (targetSpace: SpaceKind, profile: SpaceProfile) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || savingEntry.current || activeSyncConflictRef.current) throw new Error(t('同期または保存が終わってから、設定を直してください。'))
    if (targetSpace === 'shared' && !canWriteShared) throw new Error(t('共有の設定を直す権限がありません。'))
    savingEntry.current = true
    try {
      const saved = await saveLocalSpaceProfile(before, current, targetSpace, profile)
      if (sessionRef.current !== current || entriesRef.current !== before) throw new Error(t('金庫が更新されました。開き直してください。'))
      sessionRef.current = saved
      setSession(saved)
      const persisted = await readLocalSpaceProfile(targetSpace, saved)
      if (sessionRef.current === saved) setSpaceProfiles(previous => ({ ...previous, [targetSpace]: persisted }))
    } finally { savingEntry.current = false }
  }
  const generatedHistoryBase = () => {
    const current = sessionRef.current
    if (!current || activeSyncConflictRef.current || savingEntry.current) throw new Error(t('金庫の保存中です。'))
    return { current, before: entriesRef.current }
  }
  // Writes the in-memory recent-use map; while another save runs it tries again a little later.
  flushRecentUseRef.current = async () => {
    window.clearTimeout(recentUseRetry.current); recentUseRetry.current = undefined
    const retry = () => {
      if (sessionRef.current) recentUseRetry.current = window.setTimeout(() => void flushRecentUseRef.current(), 5_000)
    }
    try {
      await savingEntry.inBackground(async () => {
        const { current, before } = generatedHistoryBase()
        const result = await recordLocalEntryUses(before, current, recentUseRef.current)
        if (sessionRef.current !== current) throw new Error(t('金庫が更新されました。'))
        sessionRef.current = result.session
        setSession(result.session)
      })
    } catch { retry() }
  }
  const rememberGeneratedPassword = async (value: string, context: { entryTitle?: string; entryUrl?: string }) => {
    while (savingEntry.waiting) await savingEntry.turn
    const { current, before } = generatedHistoryBase()
    savingEntry.current = true
    try {
      const result = await recordLocalGeneratedPassword(before, current, value, context)
      if (sessionRef.current !== current) throw new Error(t('金庫が更新されました。'))
      sessionRef.current = result.session
      setSession(result.session)
    } finally { savingEntry.current = false }
  }
  // Saved searches live in the personal document; reading and writing go through the live session like the generated history.
  const savedSearchStore = {
    read: async () => {
      const current = sessionRef.current
      if (!current) throw new Error(t('金庫が閉じています。'))
      return readLocalSavedSearches(current)
    },
    save: async (next: SavedSearch[]) => {
      while (savingEntry.waiting) await savingEntry.turn
      const { current, before } = generatedHistoryBase()
      savingEntry.current = true
      try {
        const result = await saveLocalSavedSearches(before, current, next)
        if (sessionRef.current !== current) throw new Error(t('金庫が更新されました。'))
        sessionRef.current = result.session
        setSession(result.session)
        return result.searches
      } finally { savingEntry.current = false }
    },
  }
  const readGeneratedPasswordHistory = async () => {
    const current = sessionRef.current
    if (!current) throw new Error(t('金庫が閉じています。'))
    return readLocalGeneratedPasswordHistory(current)
  }

  const removeGeneratedPasswordHistory = async (id: string) => {
    while (savingEntry.waiting) await savingEntry.turn
    const { current, before } = generatedHistoryBase()
    savingEntry.current = true
    try {
      const result = await removeLocalGeneratedPasswordHistory(before, current, id)
      if (sessionRef.current !== current) throw new Error(t('金庫が更新されました。'))
      sessionRef.current = result.session
      setSession(result.session)
      return result.history
    } finally { savingEntry.current = false }
  }
  const clearGeneratedPasswordHistory = async () => {
    while (savingEntry.waiting) await savingEntry.turn
    const { current, before } = generatedHistoryBase()
    savingEntry.current = true
    try {
      const saved = await clearLocalGeneratedPasswordHistory(before, current)
      if (sessionRef.current !== current) throw new Error(t('金庫が更新されました。'))
      sessionRef.current = saved
      setSession(saved)
    } finally { savingEntry.current = false }
  }
  const readEmailAliasBase = async () => {
    const current = sessionRef.current
    if (!current) throw new Error(t('金庫が閉じています。'))
    return readLocalEmailAliasBase(current)
  }
  const rememberEmailAliasBase = async (base: string) => {
    while (savingEntry.waiting) await savingEntry.turn
    const { current, before } = generatedHistoryBase()
    savingEntry.current = true
    try {
      const saved = await saveLocalEmailAliasBase(before, current, base)
      if (sessionRef.current !== current) throw new Error(t('金庫が更新されました。'))
      sessionRef.current = saved
      setSession(saved)
    } finally { savingEntry.current = false }
  }
  // The icon and the password deadline are saved on their own, like a favorite: no edit dialog, and the
  // entry's other fields stay as they are.
  const saveEntryAttribute = async (target: VaultEntry, update: (previous: VaultEntry) => VaultEntry, what: string, done: string) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || activeSyncConflictRef.current || savingEntry.current) { setNotice(t('同期または保存が終わってから{what}を変えてください。', { what })); return false }
    const previous = before.find((item) => item.space === target.space && item.id === target.id)
    if (!previous) { setNotice(t('項目が見つかりません。選び直してください。')); return false }
    const next = update(previous)
    const changed = before.map((item) => item === previous ? next : item)
    savingEntry.current = true
    try {
      const saved = await saveLocalEntry(changed, current, next)
      if (sessionRef.current !== current) return
      sessionRef.current = saved; entriesRef.current = changed
      setSession(saved); setEntries(changed); setNotice(done)
      return true
    } catch {
      if (sessionRef.current === current) setNotice(t('{what}を保存できませんでした。金庫を開き直してください。', { what }))
      return false
    } finally {
      savingEntry.current = false
    }
  }
  const changeAuditIgnore = async (target: VaultEntry, kinds: AuditKind[], ignored: boolean) => {
    if (target.space === 'shared' && !canWriteShared) {
      setNotice(t('共有金庫の項目を点検から外すには、編集権限が必要です。'))
      return
    }
    await saveEntryAttribute(target, previous => updateAuditIgnore(previous, kinds, ignored, new Date().toISOString(), canWriteShared),
      t('点検の設定'), ignored ? t('この項目を点検から外しました') : t('この項目を点検へ戻しました'))
  }
  const upgradeEntryHttps = async (target: VaultEntry) => {
    if (target.space === 'shared' && !canWriteShared) {
      setNotice(t('共有金庫の項目の URL を直すには、編集権限が必要です。'))
      return
    }
    await saveEntryAttribute(target, previous => upgradeEntryToHttps(previous, canWriteShared),
      'URL', t('URL を https:// に直しました（前の URL は履歴に残っています）'))
  }
  const toggleEntryArchive = async (target: VaultEntry) => {
    if (target.kind === 'group') return
    const archived = !target.archived
    const referenceCount = archived ? referencingEntries(entriesRef.current.filter((entry) => entry.space === target.space), target.id).length : 0
    if (referenceCount > 0 && !await confirmAction(t('この項目を参照している項目が{referenceCount}件あります。参照先がアーカイブへ移ります。続けますか？', { referenceCount }))) return
    const saved = await saveEntryAttribute(target, previous => ({ ...previous, archived }), t('アーカイブ'), archived ? t('アーカイブへ移しました') : t('アーカイブから戻しました'))
    if (!saved) return
    applySelection(selectionAfterArchiveToggle({ selectedId, detailId, mobileView }, target.id, target.parentId))
  }
  // Attached files: added and removed from the detail pane and saved on their own like the icon.
  // Errors are thrown so the attachments section can show them next to the files.
  const saveAttachmentChange = async (target: VaultEntry, change: (previous: VaultEntry, current: VaultSession) => Promise<{ next: VaultEntry; blobs: AttachmentBlob[] }>, done: string) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || activeSyncConflictRef.current || savingEntry.current) throw new Error(t('同期または保存が終わってから、もう一度お試しください。'))
    const previous = before.find((item) => item.space === target.space && item.id === target.id)
    if (!previous) throw new Error(t('項目が見つかりません。選び直してください。'))
    savingEntry.current = true
    try {
      const { next, blobs } = await change(previous, current)
      const changed = before.map((item) => item === previous ? next : item)
      const saved = await saveLocalEntry(changed, current, next, blobs)
      if (sessionRef.current !== current || entriesRef.current !== before) throw new Error(t('金庫が更新されました。選び直してください。'))
      sessionRef.current = saved; entriesRef.current = changed
      setSession(saved); setEntries(changed); setNotice(done)
    } finally {
      savingEntry.current = false
    }
  }
  const attachFiles = (target: VaultEntry, files: File[]) => saveAttachmentChange(target, async (previous, current) => {
    // Check the size before reading the file into memory.
    const large = files.find((file) => file.size > ATTACHMENT_MAX_FILE_BYTES)
    if (large) throw new Error(t('「{name}」は {formatAttachmentSize} あります。添付は 1 ファイル 4 MB までです。', { name: large.name, formatAttachmentSize: formatAttachmentSize(large.size) }))
    const made = await Promise.all(files.map(async (file) => createAttachment({ name: file.name, type: file.type, bytes: new Uint8Array(await file.arrayBuffer()) })))
    const pool = await readLocalAttachmentPool(previous.space, current)
    const stored = new Set(pool.map((blob) => blob.id))
    const blobs = [...new Map(made.filter(({ blob }) => !stored.has(blob.id)).map(({ blob }) => [blob.id, blob])).values()]
    assertSpaceRoom(pool, blobs.reduce((total, blob) => total + attachmentPoolBytes([blob]), 0))
    return { next: { ...previous, attachments: [...(previous.attachments ?? []), ...made.map(({ attachment }) => attachment)] }, blobs }
  }, files.length === 1 ? t('「{name}」を付けました', { name: files[0]!.name }) : t('{filesCount}件のファイルを付けました', { filesCount: files.length }))
  const importClientCertificate = (target: VaultEntry, file: File) => saveAttachmentChange(target, async (previous, current) => {
    if (!isTauri()) throw new Error(t('電子証明書の読み込みはデスクトップ版だけで使えます。'))
    if (!/\.(pfx|p12)$/i.test(file.name)) throw new Error(t('pfx または p12 ファイルを選んでください。'))
    if (file.size > ATTACHMENT_MAX_FILE_BYTES) throw new Error(t('「{name}」は {formatAttachmentSize} あります。添付は 1 ファイル 4 MB までです。', { name: file.name, formatAttachmentSize: formatAttachmentSize(file.size) }))
    const password = itemFieldValue(previous, 'certificate-password')
    const bytes = new Uint8Array(await file.arrayBuffer())
    const info = await readClientCertificate(bytes, password)
    const made = await createAttachment({ name: file.name, type: file.type || 'application/x-pkcs12', bytes })
    const pool = await readLocalAttachmentPool(previous.space, current)
    const blobs = pool.some(blob => blob.id === made.blob.id) ? [] : [made.blob]
    assertSpaceRoom(pool, attachmentPoolBytes(blobs))
    const values = new Map([
      ['certificate-subject', info.subject], ['certificate-issuer', info.issuer], ['certificate-expiry', info.expiresAt], ['certificate-fingerprint', info.sha1Fingerprint],
    ])
    const fields = previous.fields.map(field => values.has(field.purpose) ? { ...field, value: values.get(field.purpose)! } : field)
    const labels = new Map([['certificate-subject', t('証明書の名義')], ['certificate-issuer', t('発行元')], ['certificate-expiry', t('有効期限')], ['certificate-fingerprint', t('SHA-1 指紋')]])
    for (const [purpose, value] of values) if (!fields.some(field => field.purpose === purpose)) fields.push({ id: crypto.randomUUID(), label: labels.get(purpose)!, value, purpose: purpose as never, sensitive: false, autofill: false })
    const attachments = [...(previous.attachments ?? []).filter(attachment => !/\.(pfx|p12)$/i.test(attachment.name)), made.attachment]
    return { next: { ...previous, fields, attachments }, blobs }
  }, t('電子証明書を読み込みました'))
  const removeAttachment = (target: VaultEntry, attachment: EntryAttachment) => saveAttachmentChange(target, async (previous) => {
    const rest = (previous.attachments ?? []).filter((item) => item.id !== attachment.id)
    const { attachments: _files, ...withoutFiles } = previous
    return { next: rest.length ? { ...previous, attachments: rest } : withoutFiles, blobs: [] }
  }, t('「{name}」を外しました（履歴から戻せます）', { name: attachment.name }))
  // Item icons: a picked local image, shrunk to 64x64 and kept in the space's content pool (customIcons.ts).
  // Only people who may write the space change it; the site is never asked for its icon.
  const mayWriteSpace = (target: VaultEntry) => target.space === 'personal' || canWriteShared
  const chooseCustomIcon = (target: VaultEntry, file: File) => saveAttachmentChange(target, async (previous, current) => {
    if (!mayWriteSpace(previous)) throw new Error(t('共有の項目の絵柄を変える権限がありません。'))
    // Check the size before reading the file into memory.
    if (file.size > CUSTOM_ICON_MAX_SOURCE_BYTES) throw new Error(t('絵柄の画像は 256 KB までです。小さい画像を選んでください。'))
    const icon = await customIconFromPickedFile(new Uint8Array(await file.arrayBuffer()))
    const pool = await readLocalAttachmentPool(previous.space, current)
    const blobs = pool.some((blob) => blob.id === icon.id) ? [] : [icon.blob]
    assertSpaceRoom(pool, attachmentPoolBytes(blobs))
    return { next: { ...previous, customIcon: icon.id }, blobs }
  }, t('項目の絵柄を付けました'))
  const removeCustomIcon = (target: VaultEntry) => saveAttachmentChange(target, async (previous) => {
    if (!mayWriteSpace(previous)) throw new Error(t('共有の項目の絵柄を変える権限がありません。'))
    const { customIcon: _previousCustomIcon, ...rest } = previous
    return { next: rest, blobs: [] }
  }, t('項目の絵柄を外しました（履歴から戻せます）'))
  // Shown icons by space and SHA-256. Content never changes under a name, so a found image is kept and
  // only images not seen yet are decrypted (once per save at most, and only when a new one appears).
  const [customIconSources, setCustomIconSources] = useState<ReadonlyMap<string, string>>(() => new Map())
  const customIconSourcesRef = useRef<ReadonlyMap<string, string>>(customIconSources)
  useEffect(() => {
    if (!session) {
      if (customIconSourcesRef.current.size) { customIconSourcesRef.current = new Map(); setCustomIconSources(customIconSourcesRef.current) }
      return
    }
    const wanted = new Map<string, { space: SpaceKind; id: string }>()
    for (const entry of entries) if (entry.customIcon) wanted.set(customIconKey(entry.space, entry.customIcon), { space: entry.space, id: entry.customIcon })
    let cancelled = false
    const current = session
    void (async () => {
      const known = customIconSourcesRef.current
      const next = new Map<string, string>()
      const missing = new Map<SpaceKind, string[]>()
      for (const [key, icon] of wanted) {
        const url = known.get(key)
        if (url) next.set(key, url)
        else missing.set(icon.space, [...(missing.get(icon.space) ?? []), icon.id])
      }
      for (const [space, ids] of missing) {
        const pool = await readLocalAttachmentPool(space, current)
        for (const id of ids) {
          const url = await customIconDataUrl(pool, id)
          if (url) next.set(customIconKey(space, id), url)
        }
      }
      if (cancelled) return
      const same = next.size === known.size && [...next].every(([key, url]) => known.get(key) === url)
      if (!same) { customIconSourcesRef.current = next; setCustomIconSources(next) }
    })().catch(() => { /* An icon that cannot be read shows the line icon instead. */ })
    return () => { cancelled = true }
  }, [session, entries])
  const saveAttachmentFile = async (target: VaultEntry, attachment: EntryAttachment) => {
    const current = sessionRef.current
    if (!current) throw new Error(t('金庫が施錠されています。'))
    downloadAttachment(attachment, await readLocalAttachment(target.space, attachment, current))
  }
  const viewAttachmentFile = async (target: VaultEntry, attachment: EntryAttachment): Promise<Uint8Array> => {
    const current = sessionRef.current
    if (!current) throw new Error(t('金庫が施錠されています。'))
    return readLocalAttachment(target.space, attachment, current)
  }
  const openKeePassImport = async () => {
    const current = sessionRef.current
    if (current) {
      const [shared, personal] = await Promise.all((['shared', 'personal'] as const).map((space) => readLocalAttachmentPool(space, current)))
      setKeePassRoom({ shared: ATTACHMENT_MAX_SPACE_BYTES - attachmentPoolBytes(shared!), personal: ATTACHMENT_MAX_SPACE_BYTES - attachmentPoolBytes(personal!) })
    }
    setDialog('keepass-import')
  }
  const openPrint = (ids: string[]) => { setPrintIds(ids); setDialog('print') }
  const closeExport = () => {
    setDialog(null)
    window.setTimeout(() => exportButton.current?.focus(), 0)
  }
  const toggleArchiveView = () => {
    setArchiveView(!archiveView)
    setSelectedId(null)
    setDetailId(null)
    setSearch('')
    setMobileView('list')
  }
  const chooseEntryIcon = async (target: VaultEntry, icon: string | undefined) => { await saveEntryAttribute(target, (previous) => {
    const { icon: _previousIcon, ...rest } = previous
    return icon ? { ...rest, icon } : rest
  }, t('アイコン'), icon ? t('アイコンを変えました') : t('アイコンを自動に戻しました')) }
  const chooseEntryNotice = async (target: VaultEntry, days: number) => { await saveEntryAttribute(target,
    (previous) => withExpiryNotice(previous, days), t('期限の知らせ'), t('有効期限の{days}日前から知らせます', { days })) }
  const chooseEntryMaxAge = async (target: VaultEntry, days: number) => { await saveEntryAttribute(target,
    (previous) => ({ ...previous, passwordMaxAgeDays: days }), t('更新期限'),
    days ? t('パスワードの更新期限を{days}日にしました', { days }) : t('パスワードの更新期限をなしにしました')) }
  // The registry is per PC: learn this PC's name once, in the Windows desktop app only.
  useEffect(() => {
    if (!osEnvironmentAvailable()) return
    void envComputerName().then(setEnvComputer).catch(() => setEnvComputer(null))
  }, [])
  // Registering an environment-variable item: the value leaves the vault only here, when the button is pressed.
  // The OS is asked only whether the name exists, never for its value, so an overwrite is confirmed blind.
  const registerEnvToOs = async (target: VaultEntry) => {
    if (envBusy) return
    const current = entriesRef.current.find((item) => item.space === target.space && item.id === target.id)
    if (!current || current.kind !== 'env') { setNotice(t('項目が見つかりません。選び直してください。')); return }
    // A registered variable can be read back by any program of this Windows user, which would show the value.
    if (hidesFillOnlySecrets(current, canWriteShared)) { setNotice(t('この項目は入力だけ許されています。OS には登録できません。')); return }
    const name = itemFieldValue(current, 'env-name')
    setEnvBusy(true)
    try {
      const probe = await envVarStatus(name)
      const plan = planEnvRegister(entriesRef.current, current, probe.exists, probe.computer)
      if (plan.step === 'refuse') { setNotice(plan.reason); return }
      if (plan.step === 'confirm' && !await confirmAction(plan.message)) return
      const done = await registerEnvVar(name, itemFieldValue(current, 'env-value'), plan.step === 'confirm' || plan.overwrite)
      setEnvComputer(done.computer)
      await saveEntryAttribute(current, (previous) => withEnvRegistration(previous,
        { name, target: ENV_TARGET_WINDOWS_USER, at: new Date().toISOString(), computer: done.computer }),
      t('OS への登録'), t('{name} を OS に登録しました。新しく開いた端末から使えます。', { name }))
    } catch (error) {
      setNotice(envErrorText(error))
    } finally { setEnvBusy(false) }
  }
  const unregisterEnvFromOs = async (target: VaultEntry) => {
    const registration = envRegistration(target)
    if (envBusy || !registration) return
    setEnvBusy(true)
    try {
      await unregisterEnvVar(registration.name)
      await saveEntryAttribute(target, withoutEnvRegistration, t('OS への登録'), t('{name} を OS から外しました。', { name: registration.name }))
    } catch (error) {
      setNotice(envErrorText(error))
    } finally { setEnvBusy(false) }
  }
  // Duplicating saves the copy at once (as KeePass does) and opens it for editing: the person only
  // changes the name and sets the new account's password, which the copy leaves empty.
  const duplicateLogin = async (target: VaultEntry) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || activeSyncConflictRef.current || savingEntry.current) { setNotice(t('同期または保存が終わってから複製してください。')); return }
    const previous = before.find((item) => item.space === target.space && item.id === target.id)
    if (!previous || previous.kind !== 'login') { setNotice(t('項目が見つかりません。選び直してください。')); return }
    if (hidesFillOnlySecrets(previous, canWriteShared)) { setNotice(t('この項目は入力だけ許されています。複製できません。')); return }
    const copy = duplicateEntry(previous)
    const changed = [...before, copy]
    savingEntry.current = true
    try {
      const saved = await saveLocalEntry(changed, current, copy)
      if (sessionRef.current !== current) return
      sessionRef.current = saved; entriesRef.current = changed
      setSession(saved); setEntries(changed); setSelectedId(copy.parentId ?? copy.id); setDetailId(copy.id)
      setEditingId(copy.id); setDraftParent(copy.parentId); setDialog('entry')
      setNotice(t('写しを作りました。名前を直し、パスワードを入れてください。'))
    } catch {
      if (sessionRef.current === current) setNotice(t('複製を保存できませんでした。金庫を開き直してください。'))
    } finally {
      savingEntry.current = false
    }
  }
  const openEntryHistory = async (entry: VaultEntry) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current
    if (!current || activeSyncConflictRef.current || savingEntry.current) { setNotice(t('同期または保存が終わってから履歴を開いてください。')); return }
    try {
      const versions = await readLocalEntryHistory(entry.space, entry.id, current)
      if (sessionRef.current !== current || !entriesRef.current?.some(item => item.id === entry.id && item.space === entry.space)) return
      // A fill-only item opened by a member who cannot write: older versions are emptied as well.
      const view = fillOnlyHistoryView(entry, versions, canWriteShared)
      setEntryHistory({ entryId: entry.id, space: entry.space, title: entry.title, current: view.current, versions: view.versions })
    } catch { if (sessionRef.current === current) setNotice(t('履歴を読み取れませんでした。金庫を開き直してください。')) }
  }
  const restoreHistoryVersion = async (versionId: string) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current, target = entryHistory
    if (!current || !before || !target || activeSyncConflictRef.current || savingEntry.current ||
      !before.some(entry => entry.id === target.entryId && entry.space === target.space)) throw new Error(t('金庫が更新されました。'))
    savingEntry.current = true
    try {
      const result = await restoreLocalEntryVersion(target.space, target.entryId, versionId, current)
      if (sessionRef.current !== current || entriesRef.current !== before) throw new Error(t('金庫が更新されました。'))
      sessionRef.current = result.session; entriesRef.current = result.entries
      setSession(result.session); setEntries(result.entries); setNotice(t('以前の内容を新しい版として保存しました'))
    } finally { savingEntry.current = false }
  }
  // The trash counts of the statistics in the security window, read only when that heading is opened.
  const countRecentlyDeleted = useCallback(async (): Promise<Record<SpaceKind, number>> => {
    const current = sessionRef.current
    if (!current) throw new Error(t('金庫が開いていません。'))
    const [shared, personal] = await Promise.all([
      readLocalRecentlyDeleted('shared', current), readLocalRecentlyDeleted('personal', current),
    ])
    return { shared: shared.length, personal: personal.length }
  }, [])
  const openActivityLog = async () => {
    const current = sessionRef.current
    if (!current) return
    try {
      const [activity, sync] = await Promise.allSettled([readLocalActivityLog(current), readVaultSyncConfig(current)])
      if (activity.status === 'rejected') throw activity.reason
      if (sessionRef.current === current) {
        setActivityRows(activity.value)
        setSyncInitialTrust(sync.status === 'fulfilled' ? sync.value?.initialTrust : undefined)
        setDialog('activity-log')
        if (sync.status === 'rejected') setNotice(t('同期の監査記録を読み取れませんでした。'))
      }
    } catch { if (sessionRef.current === current) setNotice(t('操作の記録を読み取れませんでした。金庫を開き直してください。')) }
  }
  const clearActivityLog = async () => {
    const opened = sessionRef.current?.identity
    if (!opened) return
    try {
      await savingEntry.inBackground(async () => {
        const current = sessionRef.current
        if (current?.identity !== opened) return
        const saved = await clearLocalActivityLog(entriesRef.current, current)
        if (sessionRef.current !== current) return
        sessionRef.current = saved; setSession(saved); setActivityRows([]); setNotice(t('操作の記録を消しました'))
      })
    } catch { if (sessionRef.current?.identity === opened) setNotice(t('操作の記録を消せませんでした。金庫を開き直してください。')) }
  }
  /** An item the log may jump to: still there, shown on this device (travel mode) and not archived. */
  const activityEntryShown = (targetSpace: SpaceKind, id: string) => shownEntries.find(item => item.space === targetSpace && item.id === id && !item.archived)
  const openActivityEntry = (targetSpace: SpaceKind, id: string) => {
    const target = activityEntryShown(targetSpace, id)
    if (!target) return
    setSpace(targetSpace); setSearch(''); setDialog(null)
    applySelection(selectionAfterListChoice(id, target.kind, target.parentId))
  }
  const openAuditEntry = (targetSpace: SpaceKind, id: string) => {
    if (!activityEntryShown(targetSpace, id)) return
    setAuditSelection({ space: targetSpace, id })
    openActivityEntry(targetSpace, id)
  }
  const openRecentlyDeleted = async () => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current
    if (!current || savingEntry.current || activeSyncConflictRef.current) { setNotice(t('同期または保存が終わってから開いてください。')); return }
    try {
      const [shared, personal, retention] = await Promise.all([
        readLocalRecentlyDeleted('shared', current), readLocalRecentlyDeleted('personal', current), readLocalTrashRetention(current),
      ])
      if (sessionRef.current !== current) return
      setTrashRetention(retention)
      setRecentlyDeleted([...shared.map((row) => ({ ...row, space: 'shared' as const })),
        ...personal.map((row) => ({ ...row, space: 'personal' as const }))]
        .sort((left, right) => right.deletedAt.localeCompare(left.deletedAt)))
      setDialog('recently-deleted')
    } catch { if (sessionRef.current === current) setNotice(t('削除した項目を読み取れませんでした。')) }
  }
  const restoreDeleted = async (targetSpace: SpaceKind, entryId: string | readonly string[]) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || !before || savingEntry.current || activeSyncConflictRef.current) {
      setNotice(t('同期または保存が終わってから、もう一度お試しください。'))
      return
    }
    savingEntry.current = true
    try {
      const result = await restoreLocalDeletedEntry(targetSpace, entryId, current)
      if (sessionRef.current !== current || entriesRef.current !== before) return
      sessionRef.current = result.session; entriesRef.current = result.entries
      setSession(result.session); setEntries(result.entries)
      if (typeof entryId === 'string') setDialog(null)
      setTrashUndo(null); setNotice(t('元に戻しました'))
    } catch {
      if (sessionRef.current === current) {
        setTrashUndo(null)
        setNotice(t('元に戻せませんでした。金庫を開き直してください。'))
      }
    }
    finally { savingEntry.current = false }
  }
  // The trash window has already asked the person when the new retention removes items.
  const changeClipboardClear = async (choice: ClipboardClearSeconds) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || !before || savingEntry.current || activeSyncConflictRef.current) { setNotice(t('同期または保存が終わってから変えてください。')); return }
    savingEntry.current = true
    try {
      const saved = await saveLocalClipboardClearSeconds(before, current, choice)
      if (sessionRef.current !== current) return
      sessionRef.current = saved; setSession(saved)
      setClipboardClearSeconds(choice); setClipboardClear(choice)
      setNotice(t('クリップボードを消すまでの時間を変えました'))
    } catch { if (sessionRef.current === current) setNotice(t('クリップボードを消すまでの時間を変えられませんでした。')) }
    finally { savingEntry.current = false }
  }
  const changeEquivalentDomains = async (value: EquivalentDomainSettings) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || !before || savingEntry.current || activeSyncConflictRef.current) { setNotice(t('同期または保存が終わってから変えてください。')); return false }
    savingEntry.current = true
    try {
      const saved = await saveLocalEquivalentDomains(before, current, value)
      if (sessionRef.current !== current) return false
      sessionRef.current = saved; setSession(saved)
      setExtensionEquivalentDomains(resolveEquivalentDomainGroups(value)); setEquivalentDomains(value)
      setNotice(t('同じサイトとして扱うドメインを変えました'))
      return true
    } catch { if (sessionRef.current === current) setNotice(t('同じサイトとして扱うドメインを変えられませんでした。')); return false }
    finally { savingEntry.current = false }
  }
  const changeEmailBreachWatch = async (watch: EmailBreachWatch) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || !before || savingEntry.current || activeSyncConflictRef.current) { setNotice(t('同期または保存が終わってから変えてください。')); return }
    savingEntry.current = true
    try {
      const saved = await saveLocalEmailBreachWatch(before, current, watch)
      if (sessionRef.current !== current) return
      sessionRef.current = saved; setSession(saved)
      setEmailBreachWatch(watch)
      setNotice(t('メールアドレスの漏えいの設定を保存しました'))
    } catch { if (sessionRef.current === current) setNotice(t('メールアドレスの漏えいの設定を保存できませんでした。')) }
    finally { savingEntry.current = false }
  }
  const changeTrashRetention = async (retention: TrashRetention) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || !before || savingEntry.current || activeSyncConflictRef.current) { setNotice(t('同期または保存が終わってから変えてください。')); return }
    savingEntry.current = true
    try {
      const saved = await saveLocalTrashRetention(before, current, retention)
      if (sessionRef.current !== current) return
      sessionRef.current = saved; setSession(saved)
      const personal = await readLocalRecentlyDeleted('personal', saved)
      if (sessionRef.current !== saved) return
      setTrashRetention(retention)
      setRecentlyDeleted((items) => [...items.filter((item) => item.space !== 'personal'),
        ...personal.map((row) => ({ ...row, space: 'personal' as const }))]
        .sort((left, right) => right.deletedAt.localeCompare(left.deletedAt)))
      setNotice(t('ごみ箱に残す日数を変えました'))
    } catch { if (sessionRef.current === current) setNotice(t('ごみ箱に残す日数を変えられませんでした。')) }
    finally { savingEntry.current = false }
  }
  const purgeDeleted = async (targetSpace: SpaceKind, entryId: string) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current
    const row = recentlyDeleted.find((item) => item.space === targetSpace && item.entryId === entryId)
    if (!current || !row) return
    if (savingEntry.current || activeSyncConflictRef.current) {
      setNotice(t('同期または保存が終わってから、もう一度お試しください。'))
      return
    }
    savingEntry.current = true
    try {
      const saved = await purgeLocalDeletedEntry(targetSpace, entryId, current)
      if (sessionRef.current !== current) return
      sessionRef.current = saved; setSession(saved)
      setRecentlyDeleted((items) => items.filter((item) => item.space !== targetSpace || item.rootEntryId !== row.rootEntryId))
      setTrashUndo(undo => undo?.space === targetSpace && undo.ids.includes(row.rootEntryId) ? null : undo)
      setNotice(t('削除した内容を完全に消しました'))
    } catch { if (sessionRef.current === current) setNotice(t('完全に消せませんでした。')) }
    finally { savingEntry.current = false }
  }
  const removeEntry = async () => {
    while (savingEntry.waiting) await savingEntry.turn
    const base = sessionRef.current, before = entriesRef.current
    if (!detail || !base || savingEntry.current || activeSyncConflictRef.current) return
    const plan = planEntryDeletion(before, detail)
    if (plan.status !== 'ready') {
      setNotice(plan.status === 'pending-rotation' ? t(pendingDeletionNotice) : t('項目が変更されました。選び直してください。'))
      return
    }
    const removedSet = new Set(before.filter((entry) => !plan.remaining.includes(entry)).map((entry) => `${entry.space}\u0000${entry.id}`))
    const referenceCount = new Set(before.flatMap((target) => removedSet.has(`${target.space}\u0000${target.id}`)
      ? referencingEntries(before.filter((entry) => entry.space === target.space), target.id)
        .filter((source) => !removedSet.has(`${source.space}\u0000${source.id}`)).map((source) => `${source.space}\u0000${source.id}`)
      : [])).size
    const referenceNote = referenceCount > 0 ? t('\n\n削除後に参照先が無くなる項目が{referenceCount}件あります。', { referenceCount }) : ''
    // Environment variables registered with the OS: removable from this PC, otherwise left behind on the other PC.
    const removed = before.filter((entry) => !plan.remaining.includes(entry))
    const here = osEnvironmentAvailable() && envComputer ? registeredHere(removed, envComputer) : []
    const elsewhere = removed.filter((entry) => envRegistration(entry) && !here.includes(entry))
    const elsewhereNote = elsewhere.length > 0
      ? t('\n\n別の PC で OS に登録中の環境変数（{join}）は、その PC に残ります。', { join: elsewhere.map((entry) => envRegistration(entry)!.name).join(t('・')) }) : ''
    const unregister = here.length > 0 && await confirmAction(t('この PC の OS に登録中の環境変数が{hereCount}件あります（{join}）。OS からも外しますか？\n\n「キャンセル」を押すと、OS には残り、鍵ハブの管理から外れます。', { hereCount: here.length, join: here.map((entry) => envRegistration(entry)!.name).join(t('・')) }))
    while (savingEntry.waiting) await savingEntry.turn
    if (sessionRef.current !== base || entriesRef.current !== before || savingEntry.current || activeSyncConflictRef.current) {
      if (sessionRef.current) setNotice(t('金庫が更新されました。選び直してください。'))
      return
    }
    savingEntry.current = true
    try {
      if (unregister) {
        try { for (const entry of here) await unregisterEnvVar(envRegistration(entry)!.name) }
        catch (error) { setNotice(t('{envErrorText} 削除はしていません。', { envErrorText: envErrorText(error) })); return }
      }
      if (sessionRef.current !== base) return
      const saved = await saveLocalVault(plan.remaining, base)
      if (sessionRef.current !== base || entriesRef.current !== before) return
      sessionRef.current = saved; entriesRef.current = plan.remaining
      setSession(saved); setEntries(plan.remaining); setDetailId(null)
      if (selectedId === detail.id) setSelectedId(detail.parentId)
      setNotice('')
      setTrashUndo({ space: detail.space, ids: [detail.id], message: t('「{title}」をごみ箱へ移しました。', { title: detail.title }) + referenceNote + elsewhereNote })
    } catch { if (sessionRef.current === base) setNotice(t('端末内保存に失敗しました。項目を開き直してください。')) }
    finally { savingEntry.current = false }
  }
  /** What the trash of this space keeps, read at the moment of the prompt (the personal choice may have changed). */
  const trashRetentionOf = async (session: VaultSession, kind: SpaceKind): Promise<TrashRetention> =>
    kind === 'personal' ? readLocalTrashRetention(session) : SHARED_TRASH_RETENTION
  const mergeDuplicateEntries = async (requested: DuplicateEntryGroup, keeperId: string) => {
    while (savingEntry.waiting) await savingEntry.turn
    const base = sessionRef.current, before = entriesRef.current
    if (!base || savingEntry.current || activeSyncConflictRef.current) {
      setNotice(t('同期または保存が終わってから、もう一度選んでください。'))
      return
    }
    const group = findDuplicateEntryGroups(before).find((candidate) => candidate.key === requested.key)
    if (!group) { setNotice(t('項目が変更されました。重なりを選び直してください。')); return }
    if (!canMergeDuplicateGroup(group, canWriteShared)) {
      setNotice(t('共有金庫の項目をまとめるには、編集権限が必要です。'))
      return
    }
    const keeper = group.entries.find((entry) => entry.id === keeperId)
    const plan = planDuplicateEntryMerge(before, requested, keeperId)
    if (!keeper || plan.status !== 'ready') {
      setNotice(plan.status === 'pending-rotation' ? t(pendingDeletionNotice) : t('項目が変更されました。重なりを選び直してください。'))
      return
    }
    let retention: TrashRetention
    try { retention = await trashRetentionOf(base, keeper.space) } catch { setNotice(t('設定を読めませんでした。項目を開き直してください。')); return }
    if (sessionRef.current !== base) return
    if (!await confirmAction(duplicateMergeConfirmation(keeper.title, plan, retention))) return
    const removedIds = before.filter((entry) => entry.space === keeper.space
      && !plan.entries.some((candidate) => candidate.space === entry.space && candidate.id === entry.id))
      .map((entry) => entry.id)
    while (savingEntry.waiting) await savingEntry.turn
    if (sessionRef.current !== base || entriesRef.current !== before || savingEntry.current || activeSyncConflictRef.current) {
      if (sessionRef.current) setNotice(t('金庫が更新されました。選び直してください。'))
      return
    }
    savingEntry.current = true
    try {
      const saved = await saveLocalVault(plan.entries, base, undefined, undefined, undefined, [], plan.passwordVersions)
      if (sessionRef.current !== base || entriesRef.current !== before) return
      sessionRef.current = saved; entriesRef.current = plan.entries
      setSession(saved); setEntries(plan.entries)
      applySelection(selectionAfterDuplicateMerge(
        { selectedId, detailId, mobileView }, space, keeper.space, keeper.id, keeper.parentId, removedIds,
      ))
      setNotice(t('{deletedCount}件を削除し、「{title}」へまとめました', { deletedCount: plan.deletedCount, title: keeper.title }))
    } catch { if (sessionRef.current === base) setNotice(t('端末内保存に失敗しました。金庫を開き直してください。')) }
    finally { savingEntry.current = false }
  }
  const saveBulkResult = async (current: VaultSession, before: VaultEntry[], result: BulkActionResult, done: (count: number) => string) => {
    if (result.changed === 0) throw new Error(result.rejected[0]?.reason ?? t('変わる項目がありません。'))
    const saved = await saveLocalVault(result.entries, current)
    if (sessionRef.current !== current || entriesRef.current !== before) throw new Error(t('金庫が更新されました。選び直してください。'))
    sessionRef.current = saved; entriesRef.current = result.entries
    setSession(saved); setEntries(result.entries); setListSelection({ ids: [], anchorId: null })
    focusList()
    setNotice(done(result.changed) + (result.rejected.length ? t('（{length}件は変更していません）', { length: result.rejected.length }) : ''))
  }
  const runBulkOrganize = async (action: BulkOrganizeAction, done: (count: number) => string) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || activeSyncConflictRef.current || savingEntry.current) throw new Error(t('同期または保存が終わってから、もう一度お試しください。'))
    savingEntry.current = true
    try {
      await saveBulkResult(current, before, applyBulkOrganize(before, selectedListIds, space, action, new Date().toISOString()), done)
    } finally { savingEntry.current = false }
  }
  const runBulkFavorite = async (favorite: boolean) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || activeSyncConflictRef.current || savingEntry.current) throw new Error(t('同期または保存が終わってから、もう一度お試しください。'))
    savingEntry.current = true
    try {
      await saveBulkResult(current, before, applyBulkFavorite(before, selectedListIds, space, favorite, new Date().toISOString()), (count) => favorite ? t('{count}件をお気に入りにしました', { count }) : t('{count}件をお気に入りから外しました', { count }))
    } finally { savingEntry.current = false }
  }
  const runBulkArchive = async (archived: boolean) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || activeSyncConflictRef.current || savingEntry.current) throw new Error(t('同期または保存が終わってから、もう一度お試しください。'))
    const moved = new Set(before.filter(entry => entry.space === space && selectedListIds.has(entry.id) && entry.kind !== 'group').map(entry => entry.id))
    if (archived) {
      const referenceCount = new Set([...moved].flatMap((targetId) => referencingEntries(before.filter((entry) => entry.space === space), targetId)
        .filter((source) => !moved.has(source.id)).map((source) => source.id))).size
      if (referenceCount > 0 && !await confirmAction(t('選んだ項目を参照している項目が{referenceCount}件あります。参照先がアーカイブへ移ります。続けますか？', { referenceCount }))) return
    }
    while (savingEntry.waiting) await savingEntry.turn
    if (sessionRef.current !== current || entriesRef.current !== before || savingEntry.current || activeSyncConflictRef.current) {
      throw new Error(t('金庫が更新されました。選び直してください。'))
    }
    savingEntry.current = true
    try {
      await saveBulkResult(current, before, applyBulkArchive(before, selectedListIds, space, archived, new Date().toISOString()), (count) => archived ? t('{count}件をアーカイブへ移しました', { count }) : t('{count}件をアーカイブから戻しました', { count }))
      // The moved items leave the list on show, so an open one closes instead of lingering beside the list.
      if (detailId && moved.has(detailId)) setDetailId(null)
    } finally { savingEntry.current = false }
  }
  const removeBulkEntries = async (): Promise<boolean> => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || activeSyncConflictRef.current || savingEntry.current) throw new Error(t('同期または保存が終わってから、もう一度お試しください。'))
    const targets = before.filter(entry => entry.space === space && selectedListIds.has(entry.id))
    const plan = planEntriesDeletion(before, targets)
    if (plan.status !== 'ready') throw new Error(plan.status === 'pending-rotation' ? t(pendingDeletionNotice) : t('項目が変更されました。選び直してください。'))
    const removed = before.filter(entry => !plan.remaining.includes(entry))
    const here = osEnvironmentAvailable() && envComputer ? registeredHere(removed, envComputer) : []
    const elsewhere = removed.filter(entry => envRegistration(entry) && !here.includes(entry))
    const elsewhereNote = elsewhere.length > 0
      ? t('\n\n別の PC で OS に登録中の環境変数（{join}）は、その PC に残ります。', { join: elsewhere.map(entry => envRegistration(entry)!.name).join(t('・')) }) : ''
    const removedKeys = new Set(removed.map((entry) => `${entry.space}\u0000${entry.id}`))
    const referenceCount = new Set(removed.flatMap((target) => referencingEntries(before.filter((entry) => entry.space === target.space), target.id)
      .filter((source) => !removedKeys.has(`${source.space}\u0000${source.id}`)).map((source) => `${source.space}\u0000${source.id}`))).size
    const referenceNote = referenceCount > 0 ? t('\n\n削除後に参照先が無くなる項目が{referenceCount}件あります。', { referenceCount }) : ''
    const retention = await trashRetentionOf(current, space)
    const unregister = here.length > 0 && await confirmAction(t('この PC の OS に登録中の環境変数が{hereCount}件あります（{join}）。OS からも外しますか？\n\n「キャンセル」を押すと、OS には残り、鍵ハブの管理から外れます。', { hereCount: here.length, join: here.map(entry => envRegistration(entry)!.name).join(t('・')) }))
    while (savingEntry.waiting) await savingEntry.turn
    if (sessionRef.current !== current || entriesRef.current !== before || savingEntry.current || activeSyncConflictRef.current) {
      throw new Error(t('項目が変更されました。選び直してください。'))
    }
    savingEntry.current = true
    try {
      if (unregister) {
        try { for (const entry of here) await unregisterEnvVar(envRegistration(entry)!.name) }
        catch (error) { throw new Error(t('{envErrorText} 削除はしていません。', { envErrorText: envErrorText(error) })) }
      }
      if (sessionRef.current !== current) return false
      const saved = await saveLocalVault(plan.remaining, current)
      if (sessionRef.current !== current || entriesRef.current !== before) throw new Error(t('金庫が更新されました。選び直してください。'))
      const removedIds = new Set(removed.filter(entry => entry.space === space).map(entry => entry.id))
      sessionRef.current = saved; entriesRef.current = plan.remaining
      setSession(saved); setEntries(plan.remaining); setListSelection({ ids: [], anchorId: null })
      focusList()
      if (detailId && removedIds.has(detailId)) setDetailId(null)
      if (selectedId && removedIds.has(selectedId)) setSelectedId(null)
      setNotice('')
      setTrashUndo({ space, ids: targets.map((entry) => entry.id), message: bulkDeletionNotice(plan.count, elsewhereNote + referenceNote, retention) })
      return true
    } finally { savingEntry.current = false }
  }
  const saveOrganizedEntries = async (next: VaultEntry[], summary: string) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current
    if (!current || entriesRef.current !== entries || savingEntry.current || activeSyncConflictRef.current) {
      setNotice(t('端末内保存に失敗しました'))
      return
    }
    savingEntry.current = true
    setDialog(null)
    try {
      const saved = await saveLocalVault(next, current)
      if (sessionRef.current !== current) return
      sessionRef.current = saved; entriesRef.current = next
      setSession(saved); setEntries(next); setNotice(summary)
    } catch {
      if (sessionRef.current === current) setNotice(t('端末内保存に失敗しました'))
    } finally {
      savingEntry.current = false
    }
  }
  const saveImport = async (next: VaultEntry[], summary: string, attachmentBlobs: AttachmentBlob[] = [], target?: SpaceKind,
    profile?: Partial<SpaceProfile>): Promise<boolean> => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current
    if (!current || entriesRef.current !== entries) return false
    if (savingEntry.current) { setNotice(t('金庫の保存中です。')); return false }
    const existing = new Set(entries)
    const imported = next.filter(entry => entry.kind === 'login' && !existing.has(entry)).map(entry => entry.id)
    const importRow = noteActivity({ kind: 'import', ...(target ? { space: target } : {}), count: next.filter(entry => entry.kind !== 'group' && !existing.has(entry)).length })
    savingEntry.current = true
    try {
      // The file's Meta fills only the target space's empty default user name / description (saveLocalImport).
      // The shared space is written only by someone who may write it, as for the entries.
      const fillProfile = target && profile && (target === 'personal' || canWriteShared) ? { space: target, profile } : undefined
      const saved = await saveLocalImport(next, current, attachmentBlobs, fillProfile)
      if (sessionRef.current !== current) return false
      sessionRef.current = saved; entriesRef.current = next
      setSession(saved)
      setEntries(next)
      if (fillProfile) refreshSpaceProfiles(saved)
      setRecentImports(previous => new Set([...previous, ...imported]))
      setNotice(summary)
      return true
    } catch {
      if (importRow) settleActivity([importRow])
      if (sessionRef.current === current) setNotice(t('端末内保存に失敗しました'))
      return false
    } finally {
      savingEntry.current = false
    }
  }
  const saveKeePassSync = async (result: KeePassSyncApplyResult, sourceName: string): Promise<boolean> => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current
    if (!current || entriesRef.current !== entries) return false
    if (savingEntry.current) { setNotice(t('金庫の保存中です。')); return false }
    savingEntry.current = true
    try {
      const saved = await saveLocalKeePassSync(result.entries, current, result.incomingHistoryEntries, result.attachmentBlobs)
      if (sessionRef.current !== current) return false
      sessionRef.current = saved; entriesRef.current = result.entries
      setSession(saved); setEntries(result.entries)
      setNotice(t('{sourceName}と合わせました（追加 {added}件・更新 {updated}件・削除 {deleted}件）', { sourceName, added: result.added, updated: result.updated, deleted: result.deleted }))
      return true
    } catch {
      if (sessionRef.current === current) setNotice(t('KeePassとの同期を端末内へ保存できませんでした'))
      return false
    } finally {
      savingEntry.current = false
    }
  }
  /** Temporary migration action. Discards only deletion records, change history and earlier item versions. */
  const purgeHistory = (target: SpaceKind) => {
    void savingEntry.inBackground(async () => {
      const current = sessionRef.current
      if (!current || activeSyncConflictRef.current) throw new Error('Vault is unavailable')
      const result = await purgeSpaceHistory(target, current)
      if (sessionRef.current !== current) throw new Error('Vault changed')
      sessionRef.current = result.session
      setSession(result.session)
      return result
    })
      .then((result) => {
        setNotice(result.removedTombstones + result.removedChanges + result.removedEntryVersions === 0
          ? t('{value}に消す履歴はありませんでした', { value: target === 'shared' ? t('共有') : t('個人') })
          : t('{value}の削除記録 {removedTombstones}件、変更履歴 {removedChanges}件、以前の版 {removedEntryVersions}件を消しました', { value: target === 'shared' ? t('共有') : t('個人'), removedTombstones: result.removedTombstones, removedChanges: result.removedChanges, removedEntryVersions: result.removedEntryVersions }))
      })
      .catch(() => setNotice(t('履歴を消せませんでした')))
  }
  /** Temporary migration action. Both spaces are saved from the same array, so rewriting space is enough. */
  const moveSpace = (next: VaultEntry[], summary: string) => {
    if (movesFillOnlyOutOfShared(entries, next, canWriteShared)) { setNotice(t('入力だけの項目は個人へ移せません。共有を書ける人に頼んでください。')); return }
    void saveOrganizedEntries(next, summary)
  }
  const importRows = async (batch: ImportedBatch) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current) throw new Error(t('金庫を開き直してください。'))
    const imported = batch.rows.map(row => draftToEntry(importedRowToDraft(row)))
    const next = [...before, ...imported]
    const referenced = new Set(imported.flatMap(entry => (entry.attachments ?? []).map(attachment => attachment.sha256)))
    const blobs = batch.attachmentBlobs.filter(blob => referenced.has(blob.id))
    for (const targetSpace of ['shared', 'personal'] as const) {
      const needed = new Set(imported.filter(entry => entry.space === targetSpace).flatMap(entry => (entry.attachments ?? []).map(attachment => attachment.sha256)))
      if (needed.size === 0) continue
      const pool = await readLocalAttachmentPool(targetSpace, current)
      const held = new Set(pool.map(blob => blob.id))
      assertSpaceRoom(pool, attachmentPoolBytes(blobs.filter(blob => needed.has(blob.id) && !held.has(blob.id))))
    }
    while (savingEntry.waiting) await savingEntry.turn
    if (savingEntry.current) throw new Error(t('金庫の保存中です。'))
    if (sessionRef.current !== current || entriesRef.current !== before) throw new Error(t('金庫が更新されました。'))
    const importRow = noteActivity({ kind: 'import', count: imported.filter(entry => entry.kind !== 'group').length })
    let saved: VaultSession
    savingEntry.current = true
    try { saved = await saveLocalVault(next, current, undefined, undefined, undefined, blobs) }
    catch (error) { if (importRow) settleActivity([importRow]); throw error }
    finally { savingEntry.current = false }
    if (sessionRef.current !== current) return
    sessionRef.current = saved; entriesRef.current = next
    setEntries(next)
    setSession(saved)
    const items = imported.filter(entry => entry.kind !== 'group')
    setRecentImports(previous => new Set([...previous, ...items.map(entry => entry.id)]))
    const counts = new Map<string, number>()
    for (const entry of items) counts.set(kindLabel(entry.kind), (counts.get(kindLabel(entry.kind)) ?? 0) + 1)
    const classified = [...counts].map(([label, count]) => t('{label} {count}件', { label, count })).join(t('・'))
    const skipped = batch.skippedTrashed > 0 ? t('。ごみ箱 {skippedTrashed}件は取り込みませんでした', { skippedTrashed: batch.skippedTrashed }) : ''
    setNotice(t('{source}から{itemsCount}件を取り込みました（{classified}）{skipped}', { source: batch.source, itemsCount: items.length, classified, skipped }))
    setDialog(null)
  }

  const importAuthenticator = async (choices: GoogleAuthenticatorImportChoice[]) => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current
    if (!current || entriesRef.current !== entries) throw new Error(t('金庫を開き直してください。'))
    const before = entries
    const known = new Set(before.map(entry => entry.id))
    const next = applyGoogleAuthenticatorImportChoices(before, choices)
    if (savingEntry.current) throw new Error(t('金庫の保存中です。'))
    const importRow = noteActivity({ kind: 'import', count: choices.length })
    let saved: VaultSession
    savingEntry.current = true
    try { saved = await saveLocalVault(next, current) }
    catch (error) { if (importRow) settleActivity([importRow]); throw error }
    finally { savingEntry.current = false }
    // The items are stored by now. Reporting a failure here made people read the codes again and store them twice.
    if (sessionRef.current !== current) return
    const created = next.filter(entry => !known.has(entry.id)).map(entry => entry.id)
    sessionRef.current = saved
    entriesRef.current = next
    setEntries(next)
    setSession(saved)
    setRecentImports(previous => new Set([...previous, ...created]))
    const targets = countGoogleAuthenticatorImportTargets(choices)
    setNotice(t('Google Authenticatorから{choicesCount}件を取り込みました（既存へ追加 {existing}件・新規 {created}件）', { choicesCount: choices.length, existing: targets.existing, created: targets.created }))
    setDialog(null)
  }

  // Making and restoring a vault replace whatever is stored; another window may have stored one since the start.
  const assertNoVaultToOverwrite = async () => {
    const stored = await readStoredVaultState()
    if (stored === 'ready' || (stored === 'incomplete' && !replacesIncompleteVault.current)) {
      throw new Error(t('この端末には、保存済みの金庫があります。鍵ハブを開き直してください。'))
    }
  }
  const createVault = async (passphrase: string, keyFile: unknown) => {
    await assertNoVaultToOverwrite()
    const created = await createLocalVault(passphrase, keyFile)
    recordSigningUnlock(created)
    sessionRef.current = created
    setSession(created); setEntries([]); setItemTemplates({ shared: [], personal: [] }); setSpaceProfiles({ shared: EMPTY_SPACE_PROFILE, personal: EMPTY_SPACE_PROFILE }); setTagColors(EMPTY_TAG_COLORS); setCaptureQueuePaused(false); setWindowsHelloTarget(null); setWindowsHelloEnabled(false); setAppState('unlocked')
    void activateDeviceSigner(created)
  }
  const acceptVaultUnlock = async (result: Awaited<ReturnType<typeof unlockLocalVault>>) => {
    recordSigningUnlock(result.session)
    sessionRef.current = result.session
    setSession(result.session); setEntries(result.entries); setCaptureQueuePaused(false); setAppState('unlocked')
    noteActivity({ kind: 'unlock' })
    const target = { vaultId: result.session.shared.envelope.vaultId, userId: result.session.identity.userId }
    let helloEnabled = false
    if (isTauri()) {
      try { helloEnabled = readWindowsHelloRecord(target.vaultId)?.userId === target.userId }
      catch { helloEnabled = false }
    }
    setWindowsHelloTarget(helloEnabled ? target : null); setWindowsHelloEnabled(helloEnabled)
    let codeRecord: ReturnType<typeof readEmergencyAccessRecord> = null
    try { codeRecord = readEmergencyAccessRecord(target.vaultId) } catch { codeRecord = null }
    setEmergencyAccess(codeRecord?.userId === target.userId ? emergencyAccessSummary(codeRecord) : null)
    const [sharedTemplates, personalTemplates] = await Promise.all([
      readLocalItemTemplateRecords('shared', result.session), readLocalItemTemplateRecords('personal', result.session),
    ])
    const templateSnapshot = itemTemplateSnapshotForSession(result.session, sessionRef.current, {
      shared: sharedTemplates,
      personal: personalTemplates,
    })
    if (!templateSnapshot) return
    setItemTemplates(templateSnapshot)
    refreshSpaceProfiles(result.session)
    refreshTagColors(result.session)
    // Lets shares made to this device be filled; without a fill key here the vault still opens normally.
    void bindUseOnlyFillOnUnlock(result.session).catch(() => undefined)
    void migrateUseOnlyCatalogsOnUnlock(result.session, () => sessionRef.current === result.session).catch(() => undefined)
    // Grants become readable only by unlocking. This is where "unlock = approval" holds because until then the
  // key does not exist.
    const unlockedAppAccess = await readLocalAppAccess(result.session).catch(() => EMPTY_APP_ACCESS)
    if (sessionRef.current !== result.session) return
    setAppAccess(unlockedAppAccess)
    if (!signingPump.current) void activateDeviceSigner(result.session)
  }
  const unlockAndReconcileRotation = async (userKek: Uint8Array, recoverDevice = false, recoveryCode?: string) => {
    let result = await unlockLocalVaultWithUserKek(userKek)
    let rotationNotice: string | undefined
    if (recoverDevice) {
      try { await recoverVaultDeviceIfNeeded(result.session, recoveryCode) }
      catch (error) {
        if (error instanceof SyncHttpError && (error.status === 401 || error.status === 409)) {
          rotationNotice = t('同期先でこの端末を復旧できませんでした。')
        }
      }
    }
    const adopt = async (rotated: VaultSession | undefined) => {
      if (!rotated) return
      const refreshed = await unlockLocalVaultWithUserKek(userKek)
      clearVaultSession(result.session)
      clearVaultSession(rotated)
      result = refreshed
    }
    try {
      await adopt(await receiveOrganizationRotation(result.session, userKek, AbortSignal.timeout(3_000)))
    } catch (error) {
      if (error instanceof Error && error.message === 'VAULT_ROTATION_OWNER_APPROVAL_INVALID') {
        rotationNotice = t('管理者移譲の承認を確かめられなかったため、金庫鍵を更新できませんでした。')
      } else if (error instanceof Error && error.message === 'VAULT_ROTATION_OWNER_SIGNER_UNVERIFIED') {
        rotationNotice = t('金庫鍵の更新を受け取るには、同期設定で管理者署名鍵の指紋を照合してください。')
      } else if (!(error instanceof TypeError) && !(error instanceof DOMException && error.name === 'TimeoutError')) {
        rotationNotice = t('同期先の金庫鍵の更新を取り込めませんでした。')
      }
    }
    try {
      await adopt(await receiveStaffSharedKeyRotation(result.session, userKek, AbortSignal.timeout(3_000)))
      const { pending } = await commitPendingStaffKeyRotations(result.session, userKek, AbortSignal.timeout(12_000))
      if (pending === 'unverified') {
        rotationNotice ??= t('確認できない端末があるため、共有の鍵を切り替えていません。端末の一覧で、心当たりのない端末は失効し、使う端末は追加し直してください。')
      }
      if (pending === 'recipients') {
        rotationNotice ??= t('鍵が未登録の端末を待っているため、共有の鍵を切り替えていません。「退職・利用停止」で、どの端末かを確かめて外せます。')
      }
      if (result.session.identity.role === 'owner') {
        await adopt(await receiveStaffSharedKeyRotation(result.session, userKek, AbortSignal.timeout(3_000)))
      }
    } catch (error) {
      if (!(error instanceof TypeError) && !(error instanceof DOMException && error.name === 'TimeoutError')) {
        rotationNotice ??= t('共有金庫の鍵を更新できませんでした。')
      }
    }
    if (result.session.identity.role === 'owner') {
      // An unlocked Owner can finish a suspension without keeping the raw unlock key.
      // The handle is scoped to this session and dropped on lock or unlock-key change.
      const key = await importVaultWrappingKey(userKek)
      staffRotationAccess.current?.lifetime.abort()
      staffRotationAccess.current = { key, personalDek: result.session.personal.dek, lifetime: new AbortController() }
    }
    if (rotationNotice) setNotice(rotationNotice)
    return result
  }
  const rotateAfterStaffSuspension = async (leaveOut: readonly string[] = []): Promise<StaffKeyRotationResult> => {
    const current = sessionRef.current
    const access = staffRotationAccess.current
    if (!current || !access || current.personal.dek !== access.personalDek) return { rotated: 0, pending: 'owner' }
    const signal = AbortSignal.any([access.lifetime.signal, AbortSignal.timeout(12_000)])
    const result = await commitPendingStaffKeyRotations(current, access.key, signal, leaveOut)
    if (result.rotated === 0 || signal.aborted) return result
    const adopted = await receiveStaffSharedKeyRotation(current, access.key, signal).catch(() => undefined)
    if (adopted) {
      const refreshed = await unlockLocalVaultWithUserKek(access.key).catch(() => undefined)
      adopted.shared.dek.fill(0)
      if (!refreshed) {
        if (!signal.aborted) setNotice(t('共有の鍵の更新を取り込むには、金庫を開き直してください。'))
        return result
      }
      if (signal.aborted || sessionRef.current !== current || staffRotationAccess.current !== access) {
        clearVaultSession(refreshed.session)
      } else {
        clearVaultSession(current)
        access.personalDek = refreshed.session.personal.dek
        await acceptVaultUnlock(refreshed)
      }
    } else if (!signal.aborted && sessionRef.current === current) {
      setNotice(t('共有の鍵の更新を取り込むには、金庫を開き直してください。'))
    }
    return result
  }
  const unlockVault = async (passphrase: string, keyFile: unknown) => {
    const { userKek } = await deriveVerifiedLocalUserKek(passphrase, keyFile)
    let result: Awaited<ReturnType<typeof unlockLocalVault>>
    try {
      result = await unlockAndReconcileRotation(userKek)
    } finally {
      userKek.fill(0)
    }
    await acceptVaultUnlock(result)
  }
  const unlockVaultWithEmergencyCode = async (code: string) => {
    const target = emergencyAccessTarget
    if (!target) throw new Error(t('この端末には緊急用アクセスコードがありません。'))
    const result = await unlockWithEmergencyAccessCode(target, code, undefined, (userKek) => unlockAndReconcileRotation(userKek, true, code))
    setOpenedWithEmergencyCode(true)
    await acceptVaultUnlock(result)
  }
  const createEmergencyAccess = async (passphrase: string, keyFile: unknown): Promise<string> => {
    const active = sessionRef.current
    if (!active) throw new Error(t('金庫を開き直してください。'))
    const target = { vaultId: active.shared.envelope.vaultId, userId: active.identity.userId }
    const made = await createEmergencyAccessCodeForVault(passphrase, keyFile, target)
    try {
      await stageOwnerRecoveryPublicKey(active, made.code)
      await publishPendingOwnerRecoveryPublicKey(active, AbortSignal.timeout(4_000))
    } catch {
      setNotice(t('緊急用アクセスコードを発行しました。同期先に回復用の公開鍵を登録できませんでした。'))
    }
    setEmergencyAccess(made.summary)
    return made.code
  }
  const verifyEmergencyAccessPrint = async (passphrase: string, keyFile: unknown) => {
    const active = sessionRef.current
    if (!active) throw new Error(t('金庫を開き直してください。'))
    await verifyVaultExportCredential(passphrase, keyFile, active.shared.envelope, active.identity.userId)
  }
  const revokeEmergencyAccess = async () => {
    const active = sessionRef.current
    if (!active) { setNotice(t('金庫を開き直してください')); return }
    if (!await confirmAction(t('緊急用アクセスコードを取り消します。預けた紙のコードでは、もう開けなくなります。よろしいですか？'))) return
    try {
      await stageOwnerRecoveryPublicKey(active, null)
      await publishPendingOwnerRecoveryPublicKey(active, AbortSignal.timeout(4_000))
      revokeEmergencyAccessCode(active.shared.envelope.vaultId)
      setEmergencyAccess(null)
      setNotice(t('緊急用アクセスコードを取り消しました'))
    } catch { setNotice(t('緊急用アクセスコードを取り消せませんでした')) }
  }
  const unlockVaultWithSecurityKey = async () => {
    const target = securityKeyTarget
    if (!target) throw new Error(t('この端末にはセキュリティキーが登録されていません。パスフレーズと key ファイルで開いてください。'))
    await acceptVaultUnlock(await unlockWithSecurityKey(target, undefined, unlockAndReconcileRotation))
  }
  const unlockVaultWithMyNumberCard = async (pin: string) => {
    const target = myNumberCardTarget
    if (!target) throw new Error(t('この端末にはマイナンバーカードが登録されていません。パスフレーズと key ファイルで開いてください。'))
    const reader = myNumberCardReader()
    if (!reader) throw new Error(t('この画面ではマイナンバーカードを読めません。デスクトップアプリか、鍵ハブ拡張を入れた Chrome・Edge で開いてください（同じ PC にデスクトップアプリも要ります）。'))
    await acceptVaultUnlock(await unlockWithMyNumberCard(target, pin, reader, undefined, unlockAndReconcileRotation))
  }
  // No card reader here: an iPhone reads the card and answers through the share-link relay (phoneCardReader.ts).
  const unlockVaultWithPhoneCard = async (onQr: (text: string) => void, signal: AbortSignal) => {
    const target = myNumberCardTarget
    if (!target) throw new Error(t('この端末にはマイナンバーカードが登録されていません。パスフレーズと key ファイルで開いてください。'))
    let record: ReturnType<typeof readMyNumberCardRecord> = null
    try { record = readMyNumberCardRecord(target.vaultId) } catch { record = null }
    const reader = phoneCardReader({ relayUrl: shareRelayUrl, unlockCards: phoneUnlockCards(target, record), onQr, signal })
    await acceptVaultUnlock(await unlockWithMyNumberCard(target, '', reader, undefined, unlockAndReconcileRotation))
  }
  const unlockVaultWithWindowsHello = async () => {
    const target = windowsHelloTarget
    if (!target) throw new Error(t('Windows Hello の記録がありません。パスフレーズと key ファイルで開いてください。'))
    try { await acceptVaultUnlock(await unlockWindowsHelloVault(target, (userKek) => unlockAndReconcileRotation(userKek, true))) }
    catch (error) {
      try { setWindowsHelloEnabled(readWindowsHelloRecord(target.vaultId)?.userId === target.userId) }
      catch { setWindowsHelloEnabled(false); setWindowsHelloTarget(null) }
      throw error
    }
  }
  const enableWindowsHello = async (passphrase: string, keyFile: unknown) => {
    const active = sessionRef.current
    if (!active) throw new Error(t('金庫を開き直してください。'))
    const target = { vaultId: active.shared.envelope.vaultId, userId: active.identity.userId }
    await enableWindowsHelloForVault(passphrase, keyFile, target)
    setWindowsHelloTarget(target); setWindowsHelloEnabled(true)
  }
  const disableWindowsHello = async () => {
    const active = sessionRef.current
    if (!active) throw new Error(t('金庫を開き直してください。'))
    try { await disableWindowsHelloForVault(active.shared.envelope.vaultId) }
    finally {
      let enabled = false
      try { enabled = readWindowsHelloRecord(active.shared.envelope.vaultId)?.userId === active.identity.userId }
      catch { enabled = false }
      setWindowsHelloTarget(enabled ? { vaultId: active.shared.envelope.vaultId, userId: active.identity.userId } : null)
      setWindowsHelloEnabled(enabled)
    }
  }
  /**
   * Gathers the emergency kit facts and opens the sheet. Only the sync host, the key file name and the
   * Hello flag are read; `collectEmergencyKitFacts` drops everything else (token, key file contents).
   */
  const openEmergencyKit = async () => {
    const active = sessionRef.current
    if (!active) { setNotice(t('金庫を開き直してください')); return }
    try {
      const [syncConfig, keyFile] = await Promise.all([
        readVaultSyncConfig(active),
        loadRememberedKeyFile().catch(() => null),
      ])
      if (sessionRef.current !== active) return
      setEmergencyKit(collectEmergencyKitFacts({
        now: new Date(), session: active, syncConfig, keyFile: keyFile ? { name: keyFile.name } : null, windowsHelloEnabled,
      }))
      setDialog('emergency-kit')
    } catch { setNotice(t('緊急キットに載せる設定を読めませんでした')) }
  }
  /**
   * Revoke a paired app. This rewrites the broker's ledger, so the vault is not saved
   * (it is not something to sync across devices: an approval must not spread to a different executable on
   * another device).
   */
  const revokeApp = async (appId: string) => {
    const done = await revokePairedApp(appId)
    setPairedApps(await pullPairedApps())
    setNotice(done ? t('アプリの接続を取り消しました') : t('アプリの接続を取り消せませんでした (brokerに接続できません)'))
  }
  /** Revoke from the history screen. Kept as a tombstone; the next sync removes it from the extension's
   *  unlock session. */
  const revokeGrant = (grantId: string) => {
    void updateAppAccess(state => revokeAppGrant(state, grantId)).then(async () => {
      if (!sessionRef.current) return
      try {
        await syncBrowserExtension(shownEntriesRef.current, undefined, appAccessRef.current, undefined, canUseReference, extensionNarrow)
        setNotice(t('常設の許可を取り消しました'))
      } catch {
        setNotice(t('常設の許可を取り消しました。ブラウザ拡張への反映を確認できませんでした。'))
      }
    }, () => setNotice(t('端末内保存に失敗しました')))
  }
  const restoreVault = async (file: File) => {
    if (file.size > 64 * 1024 * 1024) throw new Error(t('暗号化バックアップが大きすぎます。'))
    const backup = JSON.parse(await file.text()) as unknown
    await assertNoVaultToOverwrite()
    await restoreEncryptedVaultBackup(backup)
    lockVault()
    // The first-run screen has no session to lock, and would stay as if nothing had happened.
    setAppState('locked')
    setNotice(t('暗号化バックアップを復元しました'))
  }
  const restoreSavedVault = async (backup: EncryptedVaultBackupV1, passphrase: string, keyFile: unknown) => {
    const active = sessionRef.current
    if (!active) throw new Error(t('金庫を先に解錠してください。'))
    const metadata = await indexedDbEncryptedVaultStore.getMetadata()
    if (!metadata || metadata.organizationId !== active.identity.organizationId || metadata.userId !== active.identity.userId) {
      throw new LocalVaultWriteConflict(t('端末内の金庫が更新されました。'))
    }
    for (const { envelope } of backup.spaces) {
      try {
        await verifyVaultExportCredential(passphrase, keyFile, envelope, backup.metadata.userId)
      } catch {
        throw new Error(t('保存時の金庫パスフレーズと key ファイルで、バックアップを開けませんでした。'))
      }
    }
    if (sessionRef.current !== active) throw new LocalVaultWriteConflict(t('端末内の金庫が更新されました。'))
    const question = isBackupOfVault(backup, active)
      ? t('選んだバックアップで現在の金庫を置き換えますか？')
      : t('このバックアップは、いま開いている金庫とは別の金庫の物です。置き換えると、いまの金庫はこの端末から消えます。それでも置き換えますか？')
    // The backup carries no connection, so a synced vault stops syncing here, and connecting again follows the server.
    const leavesSync = Boolean(metadata.encryptedSyncConfig)
    const warning = leavesSync
      ? sentenceGap() + t('この端末の同期は外れます。もう一度つなぐと、サーバーにある今の内容に合わせるため、戻した内容は残らないことがあります。')
      : ''
    if (!await confirmAction(question + warning)) return
    if (sessionRef.current !== active) throw new LocalVaultWriteConflict(t('端末内の金庫が更新されました。'))
    // The restored copy has no device-specific sync configuration or in-flight rotation.
    const restored = { ...backup.metadata }
    delete restored.pendingUnlockKeyChange
    await indexedDbEncryptedVaultStore.replaceAll(backup.spaces, restored, {
      metadata,
      spaces: (['shared', 'personal'] as const).map((space) => ({
        spaceId: active.identity.spaceIds[space], envelope: active[space].envelope, revision: active[space].revision,
      })),
      isCurrent: () => sessionRef.current === active,
    })
    if (sessionRef.current === active) lockVault()
    setNotice(leavesSync ? t('暗号化バックアップを復元しました。この端末の同期は外れています。') : t('暗号化バックアップを復元しました'))
  }
  const activatePairedVault = (result: { session: VaultSession; entries: VaultEntry[] }) => {
    stopSigning()
    recordSigningUnlock(result.session)
    sessionRef.current = result.session
    setSession(result.session); setEntries(result.entries); setAppState('unlocked'); setNotice(t('この端末を追加しました'))
    noteActivity({ kind: 'unlock' })
    void Promise.all([
      readLocalItemTemplateRecords('shared', result.session), readLocalItemTemplateRecords('personal', result.session),
    ]).then(([shared, personal]) => { if (sessionRef.current === result.session) setItemTemplates({ shared, personal }) }).catch(() => undefined)
    refreshSpaceProfiles(result.session)
    refreshTagColors(result.session)
    void bindUseOnlyFillOnUnlock(result.session).catch(() => undefined)
    void migrateUseOnlyCatalogsOnUnlock(result.session, () => sessionRef.current === result.session).catch(() => undefined)
    void readLocalAppAccess(result.session).then(setAppAccess).catch(() => setAppAccess(EMPTY_APP_ACCESS))
    void activateDeviceSigner(result.session)
  }
  const connectSync = async (baseUrl: string, token: string, setup?: InitialSetupPackageV1) => {
    if (!session) throw new Error(t('金庫を先に解錠してください。'))
    const signer = setup ? await localBootstrapRotationSigner(setup, session) : undefined
    if (sessionRef.current !== session) throw new Error(t('金庫を開き直してください。'))
    setSyncState('syncing'); setSyncLabel(tKey('接続中'))
    let connected: Awaited<ReturnType<typeof configureVaultSync>>
    try {
      connected = await configureVaultSync(baseUrl, token, session, signer, setup?.bootstrap.ownerDeviceId)
    } catch (error) {
      if (sessionRef.current === session) {
        setSyncState(syncState); setSyncLabel(syncLabel)
        if (error instanceof UnverifiedRecipientProof) reportRecipientProof(true)
      }
      throw error
    }
    if (sessionRef.current !== session) return
    const opened = withPulledEntries(entriesRef.current, connected)
    entriesRef.current = opened.entries
    setEntries(opened.entries)
    setSyncConfigured(true)
    setSyncState('synced'); setSyncLabel(tKey('同期済み')); setLastSyncedAt(new Date().toISOString())
    if (setup || connected.needsMerge) {
      const result = await synchronizeVault(session)
      if (sessionRef.current !== session) return
      if (!applySyncResult(result) && connected.needsMerge && result.state !== 'conflict') throw new Error(t(result.label))
    }
    const active = sessionRef.current
    if (active) {
      void activateDeviceSigner(active).then(async () => {
        if (!setup || sessionRef.current !== active) return
        const config = await readVaultSyncConfig(active)
        if (sessionRef.current === active && config?.bootstrapCredential && config.ownerRotationSigner) {
          setSyncTrigger(value => value + 1)
        }
      }).catch(() => undefined)
    }
  }
  const selectAppHandoffCredential = async (selection: AppHandoffSelection, credentialId: string, apiId?: string) => {
    let delivered: Awaited<ReturnType<DesktopAppHandoffPump['select']>> = false
    try {
      delivered = await desktopAppHandoffPumpRef.current?.select(selection.handoffId, credentialId, selection.selectionId, apiId) ?? false
    } catch {
      // The handoff pump already displayed its stable failure code. Do not replace it
      // with "not sent": the receiver may have accepted the credential before its
      // result report failed.
      return
    }
    if (delivered === 'approval-cancelled') {
      setNotice(t('本人確認を完了できなかったため、受け渡しを保留しました。'))
      return
    }
    if (!delivered) {
      setNotice(t('候補が更新されたか、処理中です。最新の表示を確認してください。送信していません。'))
      return
    }
    setAppHandoffSelections((current) => current.filter((item) => item.handoffId !== selection.handoffId))
  }
  const syncNow = async (): Promise<string> => {
    const currentSession = sessionRef.current
    if (!currentSession) throw new Error(t('金庫を先に解錠してください。'))
    setSyncState('syncing'); setSyncLabel(tKey('同期中'))
    const result = await synchronizeVault(currentSession)
    // Saved here meanwhile: the result belongs to the vault before that save, so go again from the open one.
    if (sessionRef.current !== currentSession) { setSyncTrigger(value => value + 1); throw new Error(t('金庫が更新されました。')) }
    const applied = applySyncResult(result)
    if (result.state === 'unconfigured') throw new Error(t('先に同期サーバーを設定してください。'))
    if (result.state === 'error' || (result.state === 'conflict' && !result.pendingConflict)) throw new Error(result.label)
    if (result.state === 'conflict') return t('変更が重なった項目を選んでください。')
    if (!applied && result.state !== 'offline') throw new Error(result.label)
    return result.state === 'offline' ? t('オフラインのため、接続後に自動で再試行します。') : t('最新の暗号文へ同期しました。')
  }
  const acceptRestoredServer = async (acceptance: RestoredServerAcceptance, choices: RestoredServerChoices): Promise<void> => {
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current
    if (!current || savingEntry.current || activeSyncConflictRef.current) throw new Error(t('同期または保存が終わってから、もう一度お試しください。'))
    savingEntry.current = true
    try {
      const result = await commitRestoredServerAcceptance(current, acceptance, choices)
      if (sessionRef.current !== current) throw new Error(t('金庫が更新されました。'))
      applySyncResult(result)
    } finally { savingEntry.current = false }
    setDialog(null); setNotice(t('サーバーの今の中身を受け入れました。この端末の新しい内容を送ります。'))
    setSyncTrigger((value) => value + 1)
  }
  const resolveSyncConflict = async (choices: Record<string, VaultSyncConflictChoice>): Promise<string | void> => {
    const currentSession = sessionRef.current
    const active = activeSyncConflictRef.current
    if (!currentSession || !active) throw new Error(t('競合情報が期限切れです。もう一度同期してください。'))
    // Saved here meanwhile: the outcome belongs to the vault before that save, so go again from the open one.
    const requireSameVault = () => {
      if (sessionRef.current === currentSession) return
      clearSyncConflict(); setDialog(null); setSyncTrigger(value => value + 1)
      throw new Error(t('金庫が更新されました。'))
    }
    const result = await resolveVaultSyncConflict(currentSession, active.pending, choices)
    requireSameVault()
    if (result.state === 'synced') {
      applySyncResult(result); setDialog(null); setNotice(t('選んだ内容で同期しました'))
      return
    }
    if (result.state === 'conflict') {
      const refreshed = await synchronizeVault(currentSession)
      requireSameVault()
      applySyncResult(refreshed)
      if (refreshed.pendingConflict && refreshed.conflicts?.length) {
        return t('相手側で再び更新がありました。最新の内容を選び直してください。')
      }
      clearSyncConflict(); setDialog('sync')
      throw new Error(refreshed.label)
    }
    applySyncResult(result)
    throw new Error(result.state === 'offline' ? t('オフラインです。接続後にもう一度お試しください。') : result.label)
  }
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (appState !== 'unlocked') return
      const target = event.target
      const element = target instanceof HTMLElement ? target : null
      if (isBulkSelectionEscape(event.key, listSelection.ids.length) && !dialog && !entryHistory && !breachAlert && !appHandoffSelections[0] && !appPairing && !attachmentPreviewActive) {
        event.preventDefault()
        clearBulkSelection()
        return
      }
      const action = keyboardShortcutAction({
        key: event.key,
        ctrlKey: event.ctrlKey,
        metaKey: event.metaKey,
        shiftKey: event.shiftKey,
        altKey: event.altKey,
        inInput: Boolean(element?.matches('input, textarea, select, [contenteditable="true"]')),
        hasTextSelection: Boolean(window.getSelection()?.toString()),
        dialogHoldsWork: dialog !== null && DIALOGS_HOLDING_WORK.has(dialog),
        dialogOpen: Boolean(dialog || entryHistory || breachAlert || appHandoffSelections[0] || appPairing || attachmentPreviewActive || openModalDialogs(document).length > 0),
      }, shortcutSettings)
      if (!action) return
      event.preventDefault()
      if (action === 'focus-search') {
        setAttachmentPreviewCloseToken(current => current + 1)
        setAttachmentPreviewActive(false)
        setDialog(null)
        setEntryHistory(null)
        setBreachAlert(null)
        window.setTimeout(() => { searchInput.current?.focus(); searchInput.current?.select() }, 0)
        return
      }
      if (action === 'lock-vault') { lockVault(); return }
      if (action === 'show-shortcuts') { shortcutReturnFocus.current = null; setDialog('shortcuts'); return }
      if (action === 'new-entry') { openCreate(selected?.kind === 'group' ? selected.id : selected?.parentId ?? null); return }
      if (!detail) { setNotice(t('項目を選んでください。')); return }
      if (action === 'edit-entry') {
        if (detail.siteRotation) { setNotice(t('サイトの変更を確定または取り消してから編集してください。')); return }
        withReprompt(detail, () => { setEditingId(detail.id); setDraftParent(detail.parentId); setDialog('entry') }); return
      }
      if (action === 'open-site') {
        let usableDetail: VaultEntry
        try { usableDetail = resolveEntryReferences(detail, viewEntries, { canUse: canUseReference }) }
        catch (error) { setNotice(failureText(error, t('参照先を使えません'))); return }
        if (!usableDetail.url) { setNotice(t('この項目にはサイトが登録されていません。')); return }
        void openSitePage(usableDetail.url).catch(() => setNotice(t('サイトを開けませんでした。https のページを確認してください。')))
        return
      }
      const purpose = action === 'copy-username' ? 'username' : action === 'copy-password' ? 'password' : 'otp-secret'
      if (purpose !== 'username' && hidesFillOnlySecrets(detail, canWriteShared)) { setNotice(t('この項目は入力だけ許されています。値はコピーできません。')); return }
      let usableDetail: VaultEntry
      try { usableDetail = resolveEntryReferences(detail, viewEntries, { canUse: canUseReference }) }
      catch (error) { setNotice(failureText(error, t('参照先を使えません'))); return }
      const value = usableDetail.fields.find((field) => field.purpose === purpose)?.value ?? ''
      if (!value) { setNotice(action === 'copy-totp' ? t('この項目には確認コードが登録されていません。') : t('コピーする値が登録されていません。')); return }
      if (action === 'copy-username') {
        void navigator.clipboard.writeText(value).then(() => { noteActivity({ kind: 'copy', space: detail.space, entryId: detail.id, entryTitle: detail.title, field: 'username' }); setNotice(t('IDをコピーしました')) }).catch(() => setNotice(t('IDをコピーできませんでした。')))
        return
      }
      if (action === 'copy-password') {
        withReprompt(detail, () => void copySecret(value).then(() => { noteEntryUse(detail.id); noteActivity({ kind: 'copy', space: detail.space, entryId: detail.id, entryTitle: detail.title, field: 'password' }); setNotice(t('パスワードをコピーしました（{clipboardClearPhrase}）', { clipboardClearPhrase: clipboardClearPhrase(clipboardClear) })) }).catch(() => setNotice(t('パスワードをコピーできませんでした。'))))
        return
      }
      let config
      try { config = totpConfigFromField(value) } catch { config = null }
      if (!config) { setNotice(t('確認コードの設定を読めません。')); return }
      const totp = config
      withReprompt(detail, () => void generateTotp(totp).then(({ code }) => copySecret(code)).then(() => { noteEntryUse(detail.id); noteActivity({ kind: 'copy', space: detail.space, entryId: detail.id, entryTitle: detail.title, field: 'totp' }); setNotice(t('確認コードをコピーしました（{clipboardClearPhrase}）', { clipboardClearPhrase: clipboardClearPhrase(clipboardClear) })) }).catch(() => setNotice(t('確認コードを作れませんでした。'))))
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [appHandoffSelections, appPairing, appState, attachmentPreviewActive, breachAlert, canUseReference, canWriteShared, clearBulkSelection, detail, dialog, viewEntries, entryHistory, listSelection.ids.length, lockVault, noteEntryUse, openCreate, selected, setDialog, shortcutSettings])

  const passkeyCandidates = useMemo(() => passkeyRequest?.type === 'passkey.get'
    ? findPasskeyCandidates(shownEntries, { rpId: passkeyRequest.rp_id, allowCredentials: passkeyRequest.allow_credentials }) : [],
  [shownEntries, passkeyRequest])
  const finishPasskeyRequest = async (request: NativePasskeyRequest, response?: Parameters<typeof respondNativePasskey>[1]) => {
    handledPasskeyRequests.current.add(request.request_id)
    setPasskeyRequest(current => current?.request_id === request.request_id ? null : current)
    await respondNativePasskey(request, response)
  }
  const fallbackPasskeyRequest = async (request: NativePasskeyRequest, reason: PasskeyFailure) => {
    notePasskeyFailure(request.type, reason)
    setNotice(passkeyFailureMessage(reason))
    await finishPasskeyRequest(request).catch(() => undefined)
  }
  const confirmPasskeyUser = async (request: NativePasskeyRequest, current: VaultSession): Promise<boolean> => {
    if (!needsLocalVerification(request)) return false
    const verified = windowsHelloEnabled && windowsHelloTarget
      ? await confirmWithWindowsHello(windowsHelloTarget, (userKek) =>
        verifyUserKekForEnvelope(userKek, current.shared.envelope, current.identity.userId))
      : await new Promise<boolean>((settle) => setPasskeyCheck({ rpId: request.rp_id, settle }))
    return verified && sessionRef.current === current
  }
  const createRequestedPasskey = async (request: NativePasskeyRequest) => {
    if (request.type !== 'passkey.create') return
    if (request.expires_at_ms <= Date.now()) { await fallbackPasskeyRequest(request, 'expired'); return }
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    if (!current || savingEntry.current) { await fallbackPasskeyRequest(request, 'busy'); return }
    savingEntry.current = true
    let failure: PasskeyFailure = 'sign'
    try {
      const verified = await confirmPasskeyUser(request, current)
      if (sessionRef.current !== current || entriesRef.current !== before) { failure = 'changed'; throw new Error('vault changed') }
      if (request.expires_at_ms <= Date.now()) { failure = 'expired'; throw new Error('passkey request expired') }
      if (needsLocalVerification(request) && !verified) { failure = 'verify'; throw new Error('passkey user verification required') }
      const created = await answerPasskeyCreate(request, verified)
      const entry = createPasskeyEntry({ rpId: request.rp_id, username: request.username, userHandle: request.user_handle }, created.created, 'personal')
      const changed = [...before, entry]
      failure = 'save'
      const saved = await saveLocalEntry(changed, current, entry)
      if (sessionRef.current !== current || entriesRef.current !== before) { failure = 'changed'; throw new Error('vault changed') }
      failure = 'answer'
      if ('source' in request) {
        try {
          await finishPasskeyRequest(request, created.response)
        } catch (error) {
          const reverted = await saveLocalVault(before, saved)
          const cleaned = await purgeLocalDeletedEntry('personal', entry.id, reverted)
          if (sessionRef.current === current && entriesRef.current === before) {
            sessionRef.current = cleaned
            setSession(cleaned)
          }
          throw error
        }
        if (sessionRef.current !== current || entriesRef.current !== before) return
      }
      sessionRef.current = saved; entriesRef.current = changed
      setSession(saved); setEntries(changed)
      if (!('source' in request)) await finishPasskeyRequest(request, created.response)
      setNotice(t('パスキーを個人の金庫に保存しました'))
    } catch {
      await fallbackPasskeyRequest(request, failure)
    } finally { savingEntry.current = false }
  }
  const signWithRequestedPasskey = async (request: NativePasskeyRequest, entry: VaultEntry) => {
    if (request.type !== 'passkey.get') return
    if (request.expires_at_ms <= Date.now()) { await fallbackPasskeyRequest(request, 'expired'); return }
    while (savingEntry.waiting) await savingEntry.turn
    const current = sessionRef.current, before = entriesRef.current
    const latest = before.find(item => item.id === entry.id && item.space === entry.space)
    if (!latest) { await fallbackPasskeyRequest(request, 'no-passkey'); return }
    if (!current || savingEntry.current) { await fallbackPasskeyRequest(request, 'busy'); return }
    const credentialId = itemFieldValue(latest, 'passkey-credential-id')
    const userHandle = itemFieldValue(latest, 'passkey-user-handle')
    const privateKeyPem = itemFieldValue(latest, 'passkey-private-key')
    const signCount = Number(itemFieldValue(latest, 'passkey-sign-count'))
    if (!credentialId || !userHandle || !privateKeyPem || !Number.isSafeInteger(signCount) || signCount < 0) {
      await fallbackPasskeyRequest(request, 'incomplete'); return
    }
    savingEntry.current = true
    let failure: PasskeyFailure = 'sign'
    try {
      const verified = await confirmPasskeyUser(request, current)
      if (sessionRef.current !== current || entriesRef.current !== before) { failure = 'changed'; throw new Error('vault changed') }
      if (request.expires_at_ms <= Date.now()) { failure = 'expired'; throw new Error('passkey request expired') }
      if (needsLocalVerification(request) && !verified) { failure = 'verify'; throw new Error('passkey user verification required') }
      const assertion = await answerPasskeyGet(request, { credentialId, userHandle, privateKeyPem, signCount }, verified)
      const updated = updatePasskeyCounter(latest, assertion.signCount)
      const changed = before.map(item => item === latest ? updated : item)
      failure = 'save'
      const saved = await saveLocalEntry(changed, current, updated)
      if (sessionRef.current !== current || entriesRef.current !== before) { failure = 'changed'; throw new Error('vault changed') }
      sessionRef.current = saved; entriesRef.current = changed
      setSession(saved); setEntries(changed)
      failure = 'answer'
      await finishPasskeyRequest(request, assertion.response)
      setNotice(t('パスキーで署名しました'))
    } catch {
      await fallbackPasskeyRequest(request, failure)
    } finally { savingEntry.current = false }
  }

  if (appState === 'booting') return <main className="boot-screen"><LoaderCircle className="spin" /><span>{t('暗号化金庫を確認しています…')}</span></main>
  if (appState === 'unreadable' || appState === 'incomplete') return <VaultTroubleScreen trouble={appState}
    onStartOver={() => { replacesIncompleteVault.current = true; setAppState('setup') }} />
  if (appState === 'setup') return <><BrokerPortBanner status={brokerStatus} /><SetupScreen onCreate={createVault} onRestore={restoreVault} onPaired={activatePairedVault} /></>
  const certificateCleanupWarning = certificateCleanupFailed ? t('Windows の証明書を外せませんでした。次の施錠か再起動で再試行します。') : ''
  if (appState === 'locked') return <><BrokerPortBanner status={brokerStatus} /><LockScreen onUnlock={unlockVault} requests={pendingRequests}
    signing={signingEndsAt === null ? undefined : { endsAt: signingEndsAt, waiting: signingApprovalWaiting, stop: stopSigning }}
    certificateCleanupWarning={certificateCleanupWarning}
    windowsHello={windowsHelloTarget ? { enabled: true, onUnlock: unlockVaultWithWindowsHello } : undefined}
    emergencyAccess={emergencyAccessTarget ? { onUnlock: unlockVaultWithEmergencyCode } : undefined}
    securityKey={securityKeyTarget ? { onUnlock: unlockVaultWithSecurityKey } : undefined}
    myNumberCard={myNumberCardTarget ? { protectionReady: myNumberCardProtectionReady, onUnlock: unlockVaultWithMyNumberCard, onPhoneUnlock: shareRelayUrl ? unlockVaultWithPhoneCard : undefined } : undefined} />
    <QuickAccessHost locked entries={[]} /><SenderErrorBanner error={observationUnavailable ? 'unavailable' : senderError} placement="overlay" /></>

  // The top bar buttons fold to their icon on narrow windows, so each keeps its words as its name and tooltip.
  const syncChipLabel = !online ? t('オフライン')
    : syncState === 'unconfigured' ? t('同期: 未設定')
    : syncState === 'synced' && lastSyncedAt ? t('同期済み {toLocaleTimeString}', { toLocaleTimeString: new Date(lastSyncedAt).toLocaleTimeString(getFormatLocale(), { hour: '2-digit', minute: '2-digit' }) })
    : serverRolledBack || syncLabel === t(UNVERIFIED_RECIPIENT_PROOF) ? t('同期エラー') : t(syncLabel)
  // The dragged column widths go on the two grids that share the left column (contextbar and workspace).
  const paneWidthClass = paneWidths ? ' pane-widths' : ''
  const paneWidthStyle = paneWidths ? { '--pane-tree': `${paneWidths.tree}px`, '--pane-detail': `${paneWidths.detail}px` } as CSSProperties : undefined
  const staffDevicesLabel = isOwner ? t('職員と端末') : t('共有と移譲')
  const openStaffDevices = () => {
    setDialog(null)
    if (window.matchMedia('(max-width: 51.25rem)').matches) setMobileView('menu')
    if (bulkEntries.length > 1) setListSelection({ ids: [], anchorId: null })
    setOpenQuickActionGroup('sharing')
  }
  return <CustomIconContext.Provider value={customIconSources}><div className={`app-shell mode-${mode}`}>
    {openedWithEmergencyCode && <EmergencyAccessBanner />}
    {certificateCleanupWarning && <div className="breach-result warning" role="alert">{certificateCleanupWarning}</div>}
    <header className="topbar">
      <div className="brand"><span className="brand-mark"><KeyRound size={20} /></span><span>{t('鍵ハブ')}</span>{travelMode && <strong className="travel-mode-badge" role="status">{t('旅行モード')}</strong>}</div>
      <div className="global-search"><Search size={18} /><input ref={searchInput} value={search} onChange={(event) => { setListSelection({ ids: [], anchorId: null }); setSearch(event.target.value) }} placeholder={t('検索 (tag: url: -除外 も使えます)')} aria-label={t('金庫内を検索')} />
        <SavedSearchMenu query={search} store={savedSearchStore} onApply={(query) => { setListSelection({ ids: [], anchorId: null }); setSearch(query); searchInput.current?.focus() }} />
        <SearchHelpMenu />
        {search && <button type="button" onClick={() => { setListSelection({ ids: [], anchorId: null }); setSearch('') }} aria-label={t('検索を消去')}><X size={16} /></button>}</div>
      <div className="topbar-actions">
        {isTauri() && session && !travelMode && <DesktopPasswordCaptureInbox session={session} entries={entries} lifetime={captureLifetime}
          current={() => sessionRef.current && !activeSyncConflictRef.current ? { session: sessionRef.current, entries: entriesRef.current } : null}
          onSaved={(base, saved, next) => {
            const changedSpace = (['personal', 'shared'] as const).find(candidate =>
              canApplyCaptureSpaceSnapshot(base.session[candidate], base.session[candidate], saved[candidate]))
            const latestSession = sessionRef.current
            const latestEntries = entriesRef.current
            if (!changedSpace || !latestSession || !latestEntries ||
              latestSession.identity.spaceIds[changedSpace] !== base.session.identity.spaceIds[changedSpace] ||
              !canApplyCaptureSpaceSnapshot(base.session[changedSpace], latestSession[changedSpace], saved[changedSpace])) return
            const mergedSession = { ...latestSession, [changedSpace]: saved[changedSpace] }
            const mergedEntries = [...latestEntries.filter(entry => entry.space !== changedSpace), ...next.filter(entry => entry.space === changedSpace)]
            sessionRef.current = mergedSession; entriesRef.current = mergedEntries
            setSession(mergedSession); setEntries(mergedEntries)
          }} notify={setNotice} />}
        {/* Captured passwords wait in the extension queue during travel mode: the review shows and rewrites the whole vault. */}
        {captureExtensionId && session && !travelMode && <PasswordCaptureInbox key={passwordCaptureInboxInstanceKey(captureExtensionId, session)} session={session} entries={entries}
          extensionId={captureExtensionId} resumeRevision={captureResumeRevision} lifetime={captureLifetime}
          current={() => sessionRef.current && !activeSyncConflictRef.current && getBrowserExtensionId() === captureExtensionId
            ? { session: sessionRef.current, entries: entriesRef.current } : null}
          onSaved={(base, saved, next) => {
            const changedSpace = (['personal', 'shared'] as const).find(candidate =>
              canApplyCaptureSpaceSnapshot(base.session[candidate], base.session[candidate], saved[candidate]))
            const latestSession = sessionRef.current
            const latestEntries = entriesRef.current
            if (!changedSpace || !latestSession || !latestEntries ||
              latestSession.identity.spaceIds[changedSpace] !== base.session.identity.spaceIds[changedSpace] ||
              !canApplyCaptureSpaceSnapshot(base.session[changedSpace], latestSession[changedSpace], saved[changedSpace])) return
            const mergedSession = { ...latestSession, [changedSpace]: saved[changedSpace] }
            const mergedEntries = [...latestEntries.filter(entry => entry.space !== changedSpace),
              ...next.filter(entry => entry.space === changedSpace)]
            sessionRef.current = mergedSession; entriesRef.current = mergedEntries
            setSession(mergedSession); setEntries(mergedEntries)
          }} onReconnect={() => setDialog('extension')} notify={setNotice} />}
        <button type="button" className={`sync-chip ${online ? syncState : 'offline'}`} onClick={() => setDialog(activeSyncConflict ? 'sync-conflict' : 'sync')} aria-label={syncChipLabel} title={syncChipLabel}>{online ? <Cloud size={16} /> : <CloudOff size={16} />}<span>{syncChipLabel}</span></button>
        <button type="button" className="topbar-button" onClick={() => { setOpenQuickActionGroup(null); setDialog('security') }} aria-label={t('設定')} title={t('設定')}><Settings size={17} /><span>{t('設定')}</span></button>
        <button type="button" className="topbar-button" onClick={() => { setAuditSelection(null); setDialog('vault-audit') }}
          aria-label={t('金庫の点検')} title={t('金庫の点検')} aria-description={t('要確認の項目 {count}件', { count: auditAttentionCount })}>
          <ShieldCheck size={17} aria-hidden="true" /><span className="topbar-audit-count" aria-hidden="true">{auditAttentionCount}</span>
        </button>
        <CodeWorksShortcut key={dialog === 'codeworks' ? 'open' : 'closed'} className="topbar-button" icon onOpen={() => setDialog('codeworks')} />
        <button type="button" className="topbar-button" onClick={lockVault} aria-label={t('ロック')} title={t('ロック')}><Lock size={17} /><span>{t('ロック')}</span></button>
      </div>
    </header>

    <div className="context-row">
      <BrokerPortBanner status={brokerStatus} />
      {recipientProofWarning && <div className="signing-error-banner is-pending">
        <span role="alert">{t(UNVERIFIED_RECIPIENT_PROOF)}</span>
      </div>}
      {sizeWarning && (sizeWarning.blocked || !sizeWarningClosed) && <VaultSizeBanner warning={sizeWarning}
        onOpenHistory={() => { setOpenQuickActionGroup(null); setDialog('entry-history-settings') }} onClose={() => setSizeWarningClosed(true)} />}
      {signingPending && signingPending !== dismissedSigningError && <div className="signing-error-banner is-pending">
        <span role="status">{signingPending === 'owner'
          ? t('管理者の鍵の確認を待っています。読み出しは使えます。署名が要る操作は、管理者が確認済み端末で回復コードを再発行し、復旧すると使えます。')
          : signingPending === 'staff'
            ? t('スタッフの署名鍵の確認を待っています。読み出しは使えます。署名が要る操作は、管理者がこの端末の鍵を確認して署名した後に使えます。')
            : t('この端末の署名鍵の確認を待っています。読み出しは使えます。署名が要る操作は、管理者がこの端末を登録し直した後に使えます。')}</span>
        <button type="button" onClick={() => setDismissedSigningError(signingPending)} aria-label={t('閉じる')} title={t('閉じる')}><X size={16} aria-hidden="true" /></button>
      </div>}
      {!signingPending && signingError && signingError !== dismissedSigningError && <div className="signing-error-banner">
        <span role="alert">{signingError}</span>
        {signingRepairAvailable && <button type="button" onClick={() => { void repairSigningBinding() }} disabled={signingRepairBusy}>
          {signingRepairBusy ? t('更新中…') : t('この端末の署名鍵を更新')}
        </button>}
        <button type="button" onClick={() => setDismissedSigningError(signingError)} aria-label={t('閉じる')} title={t('閉じる')}><X size={16} aria-hidden="true" /></button>
      </div>}
      {!signingPending && !signingError && automaticSigningWarning && <div className="signing-error-banner">
        <span role="alert">{t('アプリの自動署名が続けて失敗しています。')}</span>
      </div>}
      <nav className={`contextbar${paneWidthClass}`} style={paneWidthStyle} aria-label={t('金庫と表示設定')}>
        <div className="space-switch"><button className={space === 'shared' ? 'active' : ''} type="button" onClick={() => switchSpace('shared')}><Users size={17} />{t('共有の金庫')}</button><button className={space === 'personal' ? 'active' : ''} type="button" onClick={() => switchSpace('personal')}><UserRound size={17} />{t('個人の金庫')}</button></div>
        <div className="breadcrumbs" aria-label={t('現在の場所')}><button type="button" onClick={() => chooseCollection('all')}>{vaultName}</button>{breadcrumbs.map((entry) => <span key={entry.id}><span>/</span><button type="button" onClick={() => chooseTree(entry.id)}>{entry.title}</button></span>)}{spaceProfiles[space].description && <small className="space-description" title={spaceProfiles[space].description}>{spaceProfiles[space].description}</small>}</div>
        <div className="mode-switch"><button type="button" className={mode === 'simple' ? 'active' : ''} onClick={() => setMode('simple')}><Sparkles size={15} />{t('簡単')}</button><button type="button" className={mode === 'advanced' ? 'active' : ''} onClick={() => setMode('advanced')}><LayoutList size={15} />{t('詳細')}</button></div>
      </nav>
    </div>

    <main ref={workspaceRef} className={`workspace mobile-${mobileView}${paneWidthClass}`} style={paneWidthStyle}>
      <PaneResizers workspace={workspaceRef} widths={paneWidths} onChange={changePaneWidths} />
      <TreePane tree={tree} selectedId={selectedId} space={space} onSelect={chooseTree} onCreate={openCreate} showEmptyActions={!showPersonalVaultStart}
        collections={{ allCount: allItems.length, favoriteCount: favoriteItems.length, archiveCount: archivedEntries.length, selected: archiveView ? 'archive' : selectedCollection, onSelect: chooseCollection }}
        tagTree={tagTree} selectedTag={activeTag} tagColor={tagHex} onTagSelect={(path) => { chooseTag(path); setMobileView('list') }} />
      <EntryList entries={visibleEntries} allEntries={spaceEntries} selectedId={detailId} selectedIds={selectedListIds} search={search} canUseReference={canUseReference}
        showFolderNames={selectedCollection !== null}
        heading={activeTag ? t('タグ「{activeTag}」', { activeTag }) : listHeading} sort={entrySort}
        tags={archiveView ? [] : tags} tagTree={archiveView ? [] : tagTree} selectedTag={activeTag} onTagChange={setSelectedTag}
        onManageTags={!archiveView && managedTags.length > 0 ? () => setDialog('tag-manager') : undefined} onSortChange={(next) => {
        setEntrySort(next)
        try { saveEntrySort(next) } catch { setNotice(t('並べ替え設定を保存できませんでした')) }
      }} onSelect={chooseList} onCreate={archiveView || showPersonalVaultStart ? undefined : () => openCreate(selected?.kind === 'group' ? selected.id : selected?.parentId ?? null)}
        onClearSelection={clearBulkSelection} onExitArchive={archiveView ? toggleArchiveView : undefined}
        leadingContent={showPersonalVaultStart ? <div className="empty-state empty-personal-vault">
          <p>{t('個人の金庫はまだ空です。')}</p>
          <div className="empty-vault-actions">
            <button type="button" className="primary" onClick={() => openCreate(null)}>{t('最初の項目を登録')}</button>
            <button type="button" className="secondary" onClick={() => setDialog('import')}>{t('他のアプリから取り込む')}</button>
          </div>
        </div> : references.length > 0 && <div className="category-references"><strong>{t('他の持ち主のログインを参照')}</strong>{references.map(entry =>
          <button key={entry.id} type="button" className="text-button" onClick={() => chooseTree(entry.id)}>{t('{displayPath} を開く', { displayPath: displayPath(spaceEntries, entry.id) })}</button>)}</div>} />
      {showPersonalVaultStart ? <aside className="pane detail-pane empty-detail" aria-hidden="true" /> : <DetailPane key={detail && detail.space + '/' + detail.id}
        onReturnToAudit={detail && auditSelection?.space === detail.space && auditSelection.id === detail.id ? () => {
          setAuditSelection(null)
          setDialog('vault-audit')
        } : undefined} secretsHidden={detailSecretsHidden} lastUsedAt={detail ? entryLastUsedAt(detail, recentUse) : undefined} onUsed={detail ? () => noteEntryUse(detail.id) : undefined} siteBreaches={siteBreaches.list?.breaches} twoFactorSites={twoFactorSites.list?.sites} siteRotation={detail && !detail.archived && !detailSecretsHidden && <SiteRotationPanel key={detail.space + '/' + detail.id} entry={detail}
        current={() => sessionRef.current && !activeSyncConflictRef.current
          ? entriesRef.current.find(item => item.id === detail.id && item.space === detail.space) : undefined}
        save={async (expected, next) => {
          while (savingEntry.waiting) await savingEntry.turn
          const base = sessionRef.current, before = entriesRef.current
          if (!base || activeSyncConflictRef.current || savingEntry.current || !before.includes(expected)) throw new Error(t('金庫が更新されました。選び直してください。'))
          savingEntry.current = true
          try {
            const changed = before.map(item => item === expected ? next : item)
            const saved = await saveLocalEntry(changed, base, next)
            if (sessionRef.current !== base || entriesRef.current !== before) throw new Error(t('金庫を開き直し、保留中の変更を確認してください。'))
            sessionRef.current = saved; entriesRef.current = changed
            setSession(saved); setEntries(changed)
          } finally { savingEntry.current = false }
        }} />} entry={detail} allEntries={activeEntries} relatedEntries={viewEntries} mode={mode} onChooseIcon={detail ? (icon) => chooseEntryIcon(detail, icon) : undefined} onChooseMaxAge={detail ? (days) => chooseEntryMaxAge(detail, days) : undefined} onChooseNotice={detail ? (days) => chooseEntryNotice(detail, days) : undefined} onHistory={detail ? () => withReprompt(detail, () => void openEntryHistory(detail)) : undefined} onDuplicate={detail?.kind === 'login' && !detail.archived && !detailSecretsHidden ? () => void duplicateLogin(detail) : undefined} onShareLink={detail && !detail.archived && !detailSecretsHidden && shareableFields(detail).length > 0 ? () => withReprompt(detail, () => setSharingKey(detail.space + '/' + detail.id)) : undefined}
        canUseReference={canUseReference} onTagSelect={chooseTag} tagColor={tagHex} onArchive={detail && detail.kind !== 'group' ? () => { void toggleEntryArchive(detail) } : undefined}
        onAttach={detail && detail.kind !== 'group' ? (files) => attachFiles(detail, files) : undefined}
        onViewAttachment={detail ? (attachment) => viewAttachmentFile(detail, attachment) : undefined}
        onImportClientCertificate={detail?.kind === 'client-certificate' ? (file) => importClientCertificate(detail, file) : undefined}
        onAttachmentPreviewActivityChange={setAttachmentPreviewActive}
        attachmentPreviewCloseToken={attachmentPreviewCloseToken}
        onSaveAttachment={detail ? (attachment) => saveAttachmentFile(detail, attachment) : undefined}
        onRemoveAttachment={detail ? (attachment) => removeAttachment(detail, attachment) : undefined}
        onOpenRelated={openRelated}
        onRemoveRelated={detail && (detail.space === 'personal' || canWriteShared) ? (id) => void saveEntryAttribute(detail,
          (previous) => ({ ...previous, relatedIds: (previous.relatedIds ?? []).filter((relatedId) => relatedId !== id) }),
          t('関連する項目'), t('関連を外しました')) : undefined}
        onEdit={() => { if (detail) withReprompt(detail, () => { setEditingId(detail.id); setDraftParent(detail.parentId); setDialog('entry') }) }} onDelete={removeEntry}
        repromptLocked={detail ? !repromptGrants.current.isConfirmed(detail) : false}
        onReprompt={detail ? () => withReprompt(detail, () => undefined) : undefined}
          envOs={detail?.kind === 'env' && !detailSecretsHidden && osEnvironmentAvailable() ? { computer: envComputer, busy: envBusy,
            onRegister: () => void registerEnvToOs(detail), onUnregister: () => void unregisterEnvFromOs(detail) } : undefined} />}
    </main>

    <aside id="vault-quick-actions" className={`quick-actions${mobileView === 'menu' ? ' mobile-menu-open' : ''}`} aria-label={quickActionsLabel(bulkEntries.length)}>
      <SenderErrorBanner error={observationUnavailable ? 'unavailable' : senderError} placement="bar" />
      {bulkEntries.length > 1 ? <BulkQuickActions count={bulkEntries.length} groups={bulkGroups} tags={bulkTags}
        onMove={parentId => runBulkOrganize({ type: 'move', parentId }, (count) => t('{count}件を移動しました', { count }))}
        onAddTag={tag => runBulkOrganize({ type: 'add-tag', tag }, (count) => t('{count}件にタグを足しました', { count }))}
        onRemoveTag={tag => runBulkOrganize({ type: 'remove-tag', tag }, (count) => t('{count}件からタグを外しました', { count }))}
        onFavorite={runBulkFavorite} onArchive={runBulkArchive} archiveView={archiveView} onDelete={removeBulkEntries} onClear={clearBulkSelection} onPrint={() => openPrint(bulkEntries.map(entry => entry.id))} /> : <>
      <QuickActionGroup id="quick-import-export" label={t('取り込みと書き出し')} icon={<Download size={17} />}
        open={openQuickActionGroup === 'import-export'} onOpenChange={open => setOpenQuickActionGroup(open ? 'import-export' : null)} buttonRef={exportButton}>
        <button type="button" onClick={() => setDialog('import')}><Download size={17} />{t('他のアプリ・ブラウザから取り込む')}</button>
        <button type="button" onClick={() => void openKeePassImport()}><FileKey size={17} />{t('KeePass から取り込む')}</button>
        <ExportQuickAction onOpen={() => setDialog('export')} />
        <button type="button" disabled={!detail || detail.kind === 'group'} onClick={() => { if (detail) openPrint([detail.id]) }}><Printer size={17} />{t('この項目を印刷')}</button>
        <button type="button" onClick={() => setDialog('backup')}><Archive size={17} />{t('バックアップ')}</button>
      </QuickActionGroup>
      <QuickActionGroup id="quick-organize" label={t('整理')} icon={<LayoutList size={17} />}
        open={openQuickActionGroup === 'organize'} onOpenChange={open => setOpenQuickActionGroup(open ? 'organize' : null)}>
        <button type="button" onClick={() => { setClassifyRecent(false); setDialog('categories') }}><LayoutList size={17} />{t('持ち主と種類で分類する')}</button>
        <button type="button" onClick={() => setDialog('space-migration')}><ArrowLeftRight size={17} />{t('スペースを一括で移す（移行用）')}</button>
        <button type="button" onClick={() => setDialog('organize')}><Bot size={17} />{t('AIに整理してもらう')}</button>
        <button type="button" onClick={toggleArchiveView}><Archive size={17} />{archiveView ? t('通常の一覧に戻る') : t('アーカイブ')}</button>
        <button type="button" onClick={() => void openRecentlyDeleted()}><Trash2 size={17} />{t('最近削除した項目')}</button>
      </QuickActionGroup>
      <QuickActionGroup id="quick-autofill-keys" label={t('自動入力と鍵')} icon={<KeyRound size={17} />}
        buttonRef={autofillKeysMenuButton}
        open={openQuickActionGroup === 'autofill-keys'} onOpenChange={open => setOpenQuickActionGroup(open ? 'autofill-keys' : null)}>
        <button type="button" onClick={() => setDialog('password-generator')}><Sparkles size={17} />{t('パスワードを作る')}</button>
        <button type="button" onClick={() => setDialog('extension')}><PlugZap size={17} />{t('ブラウザ自動入力')}</button>
        <button type="button" onClick={() => { setDialog('app-deliveries'); void pullPairedApps().then(setPairedApps).catch(() => setPairedApps([])) }}><ShieldCheck size={17} />{t('アプリへの受け渡し履歴')}</button>
        <button type="button" aria-label={t('SSH の鍵を作成・取り込み・書き出し')} onClick={() => setDialog('ssh-key')}><KeyRound size={17} />{t('SSH の鍵')}</button>
        {isTauri() && <button type="button" aria-label={t('SSH agent の設定を開く')} onClick={() => setDialog('ssh-agent')}><ShieldCheck size={17} />SSH agent</button>}
        {isTauri() && <button type="button" aria-label={t('Windows のパスキーの設定を開く')} onClick={openWindowsPasskey}><KeyRound size={17} />{t('Windows のパスキー')}</button>}
      </QuickActionGroup>
      <QuickActionGroup id="quick-sharing" label={staffDevicesLabel} icon={<Users size={17} />}
        open={openQuickActionGroup === 'sharing'} onOpenChange={open => setOpenQuickActionGroup(open ? 'sharing' : null)} align="end">
        {isOwner && <button type="button" onClick={() => setDialog('pairing')}><Smartphone size={17} />{t('自分の端末を管理')}</button>}
        {isOwner && <button type="button" onClick={() => setDialog('staff-provisioning')}><UserPlus size={17} />{t('スタッフを招待')}</button>}
        {isOwner && <button type="button" onClick={() => setDialog('use-only-share')}><Share2 size={17} />{t('自動入力専用で共有')}</button>}
        {isOwner && <button type="button" onClick={() => setDialog('owner-recovery')}><UserCheck size={17} />{t('スタッフ・退職時の引継ぎ')}</button>}
        {isOwner && <button type="button" onClick={() => setDialog('staff-suspension')}><UserX size={17} />{t('退職・利用停止')}</button>}
        {isOwner && <button type="button" onClick={() => setDialog('owner-transfer')}><KeyRound size={17} />{t('管理者を移譲')}</button>}
        {!isOwner && <button type="button" onClick={() => setDialog('use-only-received')}><Share2 size={17} />{t('共有された項目（自動入力専用）')}</button>}
        {!isOwner && <button type="button" onClick={() => setDialog('receive-owner-transfer')}><Users size={17} />{t('管理者移譲を受ける')}</button>}
        {mode === 'advanced' && <button type="button" onClick={() => setDialog('sync')}><Shield size={17} />{t('同期設定')}</button>}
      </QuickActionGroup>
      {(['personal', 'shared'] as const).map(target => {
        const count = entries.filter(entry => entry.space === target && recentImports.has(entry.id)).length
        return count > 0 && <button type="button" key={target} onClick={() => { switchSpace(target); setClassifyRecent(true); setDialog('categories') }}>
          <LayoutList size={17} />{t('{vault}に取り込んだ{count}件を分類する', { vault: target === 'personal' ? t('個人の金庫') : t('共有の金庫'), count })}</button>
      })}
      <button
        ref={shortcutMenuButton}
        type="button"
        aria-label={t('キーボードの近道を開く（{keyboardShortcutLabel}）', { keyboardShortcutLabel: keyboardShortcutLabel(shortcutSettings, 'show-shortcuts') })}
        title={t('キーボードの近道を開く（{keyboardShortcutLabel}）', { keyboardShortcutLabel: keyboardShortcutLabel(shortcutSettings, 'show-shortcuts') })}
        onClick={() => { shortcutReturnFocus.current = shortcutMenuButton.current; setDialog('shortcuts') }}
      ><Menu size={17} />{t('キーボードの近道')}<kbd aria-hidden="true">{keyboardShortcutHint(shortcutSettings, 'show-shortcuts')}</kbd></button>
      </>}
    </aside>
    <nav className="mobile-nav" onClick={() => setOpenQuickActionGroup(null)}>
      <button className={mobileView === 'tree' ? 'active' : ''} onClick={() => setMobileView('tree')}><Menu />{t('フォルダー')}</button>
      <button className={mobileView === 'list' ? 'active' : ''} onClick={() => setMobileView('list')}><LayoutList />{t('一覧')}</button>
      <button className={mobileView === 'detail' ? 'active' : ''} onClick={() => setMobileView('detail')} disabled={!detail}><KeyRound />{t('詳細')}</button>
      <button className={mobileView === 'menu' ? 'active' : ''} aria-current={mobileView === 'menu' ? 'page' : undefined}
        aria-controls="vault-quick-actions" onClick={() => setMobileView('menu')}><Menu aria-hidden="true" />{t('メニュー')}</button>
    </nav>

    {dialog === 'entry' && (() => {
      const editing = editingId ? spaceEntries.find((entry) => entry.id === editingId) : undefined
      // Files are saved on their own, as in the detail pane; "Update" keeps them (draftToEntry copies them over).
      return <EntryDialog entry={editing} parentId={draftParent} allEntries={viewEntries} currentSpace={space} mode={mode} canEditRelated={canWriteShared} canMarkFillOnly={canWriteShared} canUseReference={canUseReference}
        itemTemplates={itemTemplates} onChangeItemTemplates={changeItemTemplates} onSave={saveEntry}
        defaultUserNames={{ shared: spaceProfiles.shared.defaultUserName, personal: spaceProfiles.personal.defaultUserName }} onClose={() => setDialog(null)}
        generatedPasswordHistory={{
          remember: rememberGeneratedPassword,
          read: readGeneratedPasswordHistory,
          remove: removeGeneratedPasswordHistory,
          clear: clearGeneratedPasswordHistory,
        }}
        emailAliasBase={{ read: readEmailAliasBase, remember: rememberEmailAliasBase }}
        attachments={editing && editing.kind !== 'group' ? { onAttach: (files) => attachFiles(editing, files),
          onSaveAttachment: (attachment) => saveAttachmentFile(editing, attachment), onRemoveAttachment: (attachment) => removeAttachment(editing, attachment) } : undefined}
        customIcon={editing && editing.kind !== 'group' && mayWriteSpace(editing) ? { onChooseCustomIcon: (file) => chooseCustomIcon(editing, file),
          onRemoveCustomIcon: () => removeCustomIcon(editing) } : undefined} />
    })()}
    {dialog === 'password-generator' && <StandalonePasswordGeneratorDialog onClose={closePasswordGenerator} history={{
      remember: value => rememberGeneratedPassword(value, {}),
      read: readGeneratedPasswordHistory,
      remove: removeGeneratedPasswordHistory,
      clear: clearGeneratedPasswordHistory,
    }} />}
    {entryHistory && <EntryHistoryDialog title={entryHistory.title} current={entryHistory.current}
      versions={entryHistory.versions} onRestore={restoreHistoryVersion}
      holdsItems={entries.some(entry => entry.space === entryHistory.space && entry.parentId === entryHistory.entryId)}
      restoreBlockedReason={entries.find(entry => entry.id === entryHistory.entryId && entry.space === entryHistory.space)?.siteRotation
        ? t('サイトのパスワード変更を確定または取り消してから、履歴を復元してください。') : undefined}
      onClose={() => setEntryHistory(null)} />}
    {dialog === 'tag-manager' && <TagManagerDialog tags={managedTags} canEdit={space === 'personal' || canWriteShared}
      tagColor={(tag) => tagColorOf(tagColors, space, tag)?.id} onColor={changeTagColor}
      onRename={(source, next) => saveManagedTags(source, next)} onRemove={(source) => saveManagedTags(source)} onClose={() => setDialog(null)} />}
    {dialog === 'recently-deleted' && <RecentlyDeletedDialog rows={recentlyDeleted} retention={trashRetention}
      onRetentionChange={(retention) => void changeTrashRetention(retention)} onRestore={(targetSpace, id) => void restoreDeleted(targetSpace, id)}
      onPurge={(targetSpace, id) => void purgeDeleted(targetSpace, id)} onClose={() => setDialog(null)} />}
    {dialog === 'import' && <CsvImportDialog existing={entries} canWriteShared={canWriteShared} onImport={importRows}
      onImportAuthenticator={importAuthenticator} onClose={() => setDialog(null)} />}
    {dialog === 'keepass-import' && <KeePassImportDialog existing={entries} canWriteShared={canWriteShared} attachmentRoom={keePassRoom} session={session ?? undefined} onImport={saveImport} onSync={saveKeePassSync} onClose={() => setDialog(null)} />}
    {dialog === 'print' && <PrintItemsDialog entries={spaceEntries.filter(entry => printIds.includes(entry.id))} allEntries={entries}
      session={session ?? undefined} canUseReference={canUseReference} onClose={() => { setDialog(null); setPrintIds([]) }} />}
    {dialog === 'export' && <ExportDialog entries={exportEntries} session={session ?? undefined} defaultSpace={space} onExported={count => noteActivity({ kind: 'export', count })} onClose={closeExport} />}
    {dialog === 'ssh-key' && <SshKeyDialog entries={viewEntries} session={session ?? undefined} defaultSpace={space} onSave={saveEntry} onClose={() => setDialog(null)} />}
    {dialog === 'windows-passkey' && <WindowsPasskeyProviderDialog status={windowsPasskey} busy={windowsPasskeyBusy} error={windowsPasskeyError} onChange={enabled => void changeWindowsPasskey(enabled)} onClose={() => setDialog(null)} />}
    {dialog === 'ssh-agent' && <SshAgentDialog enabled={sshAgentEnabled} status={sshAgentState} onChange={changeSshAgent} onClose={() => setDialog(null)} />}
    {dialog === 'space-migration' && <SpaceMigrationDialog entries={entries} onMove={moveSpace} onPurgeHistory={purgeHistory} onClose={() => setDialog(null)} />}
    {dialog === 'extension' && <BrowserExtensionDialog onConnect={async (extensionId) => {
      if (extensionId !== captureExtensionId) { captureLifetime.current?.abort(); setCaptureExtensionId('') }
      await syncBrowserExtension(shownEntries, extensionId, appAccess, undefined, canUseReference, extensionNarrow)
      if (sessionRef.current && getBrowserExtensionId() === extensionId) {
        setCaptureQueuePaused(false)
        setCaptureExtensionId(extensionId)
        setCaptureResumeRevision(value => value + 1)
        // An extension connected after unlock has no fill key on the server yet; register it now, not at the next unlock.
        void bindUseOnlyFillOnUnlock(sessionRef.current).catch(() => undefined)
      }
    }} onClose={() => setDialog(null)} />}
    {dialog === 'app-deliveries' && <AppDeliveryHistoryDialog state={appAccess} entries={entries} pairedApps={pairedApps} onRevoke={revokeGrant} onRevokeApp={(appId) => void revokeApp(appId)} onClose={() => setDialog(null)} />}
    {session && bootstrapCredentialResult && (!dialog || dialog === 'sync') && <BootstrapCredentialResultDialog
      result={bootstrapCredentialResult} onClose={() => { setBootstrapCredentialResult(undefined); setDialog(null) }} />}
    {dialog === 'sync' && session && !bootstrapCredentialResult && <SyncSettingsDialog
      onCreateSetup={async profile => {
        if (await readVaultSyncConfig(session)) throw new Error(t('初回設定は同期先を登録していない金庫から作成してください。'))
        return createInitialSetupPackage(profile, session, () => sessionRef.current === session)
      }}
      onReadSigningCandidate={isOwner ? async () => {
        const currentDevices = (await listOwnDevices(session)).filter(device => device.current && device.revokedAt === null)
        if (currentDevices.length !== 1) throw new Error('CURRENT_DEVICE_UNAVAILABLE')
        const device = currentDevices[0]!
        const signer = await readDeviceSigningPublicKey(indexedDbDeviceLocalStore, device.id)
        if (sessionRef.current !== session) throw new Error('DEVICE_SIGNING_KEY_SUPERSEDED')
        return createOwnerSigningCandidate(session.identity, signer)
      } : undefined}
      onConfirmOwnerSigner={async (value, fingerprint) => {
        if (sessionRef.current !== session) throw new Error(t('金庫を開き直してください。'))
        await confirmOwnerRotationSigner(session, parseOwnerRotationSigner(value, session.identity), fingerprint)
        setSyncTrigger(value => value + 1)
      }}
      onConnect={connectSync} onSyncNow={syncConfigured ? syncNow : undefined}
      serverRolledBack={serverRolledBack} onAcceptRestored={isOwner ? () => setDialog('accept-restored') : undefined} onClose={() => setDialog(null)} />}
    {dialog === 'accept-restored' && session && <AcceptRestoredServerDialog session={session} onCommit={acceptRestoredServer} onClose={() => setDialog('sync')} />}
    {dialog === 'codeworks' && <CodeWorksSettingsDialog onClose={() => setDialog(null)} />}
    {dialog === 'sync-conflict' && activeSyncConflict && <SyncConflictDialog conflicts={activeSyncConflict.conflicts} onResolve={resolveSyncConflict} onClose={() => { clearSyncConflict(); setDialog(null) }} />}
    {dialog === 'organize' && <OrganizeDialog entries={entries} space={space} onApply={saveOrganizedEntries} onClose={() => setDialog(null)} />}
    {dialog === 'categories' && <CategoryDialog entries={entries} space={space} onlyIds={classifyRecent ? recentImports : undefined} onClose={() => setDialog(null)} onSave={async next => {
      while (savingEntry.waiting) await savingEntry.turn
      const current = sessionRef.current
      if (!current) throw new Error(t('金庫を解錠してください。'))
      if (savingEntry.current || activeSyncConflictRef.current || entriesRef.current !== entries) throw new Error(t('金庫が更新されました。'))
      savingEntry.current = true
      try {
        const saved = await saveLocalVault(next, current)
        if (sessionRef.current !== current) throw new Error(t('金庫が更新されました。'))
        sessionRef.current = saved; entriesRef.current = next
        setSession(saved)
      } finally { savingEntry.current = false }
      setEntries(next); setDialog(null); setNotice(t('選んだ分類を端末内に保存しました'))
    }} />}
    {dialog === 'backup' && <BackupDialog onClose={() => setDialog(null)} />}
    {dialog === 'pairing' && session && <DevicePairingDialog session={session} onClose={() => setDialog(null)} onCurrentDeviceRevoked={lockVault} />}
    {dialog === 'owner-recovery' && session && <OwnerRecoveryDialog session={session} initialUserId={ownerRecoveryTarget} onClose={() => { setOwnerRecoveryTarget(undefined); setDialog(null) }} />}
    {dialog === 'use-only-share' && session && isOwner && <UseOnlyShareContainer key={String(syncConfigured)} session={session} entries={entries} sourceEntries={spaceEntries}
      onSaved={(saved, message) => { sessionRef.current = saved; setSession(saved); setNotice(message) }} onOpenSync={syncConfigured ? undefined : () => setDialog('sync')} onClose={() => setDialog(null)} />}
    {dialog === 'use-only-received' && session && <UseOnlyReceivedDialog session={session} onOpenSite={(origin) => { window.open(origin, '_blank', 'noopener,noreferrer') }} onClose={() => setDialog(null)} />}
    {dialog === 'staff-provisioning' && session && <StaffProvisioningDialog session={session} onClose={() => setDialog(null)} />}
    {dialog === 'staff-suspension' && session && <StaffSuspensionDialog session={session} onRotate={rotateAfterStaffSuspension} onReviewPersonal={(userId) => { setOwnerRecoveryTarget(userId); setDialog('owner-recovery') }}
      confirmRecoveryWithHello={windowsHelloEnabled && windowsHelloTarget ? async (check) => {
        if (sessionRef.current !== session) return false
        const verified = await confirmWithWindowsHello(windowsHelloTarget, async (userKek) =>
          await verifyUserKekForEnvelope(userKek, session.shared.envelope, session.identity.userId) &&
          sessionRef.current === session && await check(userKek))
        return verified && sessionRef.current === session
      } : undefined} onClose={() => setDialog(null)} />}
    {dialog === 'owner-transfer' && session && isOwner && <OwnerTransferDialog session={session} onTransferred={lockVault} onClose={() => setDialog(null)} />}
    {dialog === 'receive-owner-transfer' && session && !isOwner && <ReceiveOwnerTransferDialog session={session} onActivated={lockVault} onClose={() => setDialog(null)} />}
    {breachAlert && appState === 'unlocked' && <BreachAlertDialog rows={breachAlert} onOpenEntry={(targetSpace, id) => {
      setBreachAlert(null); openLogin(targetSpace, id)
    }} onClose={() => setBreachAlert(null)} />}
    {dialog === 'shortcuts' && <KeyboardShortcutsDialog
      shortcuts={shortcutSettings}
      onChange={changeShortcutSettings}
      onClose={closeShortcutDialog}
    />}
    {dialog === 'travel-mode' && <TravelModeDialog on={travelMode} session={session ?? undefined} onClose={() => setDialog('security')}
      onChanged={next => { setTravelMode(next); setSelectedId(null); setDetailId(null); setListSelection({ ids: [], anchorId: null }); setNotice(next ? t('旅行モードを入にしました') : t('旅行モードを切にしました')); setDialog('security') }} />}
    {dialog === 'emergency-access' && <EmergencyAccessCodeDialog replacing={Boolean(emergencyAccess)} onCreate={createEmergencyAccess}
      onVerifyPassphrase={verifyEmergencyAccessPrint} onClose={() => setDialog('security')} />}
    {dialog === 'emergency-kit' && emergencyKit && <EmergencyKitDialog facts={emergencyKit} onPrint={() => noteActivity({ kind: 'print' })} onClose={() => { setEmergencyKit(null); setDialog('security') }} />}
    {dialog === 'activity-log' && <ActivityLogDialog rows={activityRows} initialTrust={syncInitialTrust} canOpen={(target, id) => Boolean(activityEntryShown(target, id))}
      onOpenEntry={openActivityEntry} onClear={() => void clearActivityLog()} onClose={() => setDialog('security')} />}
    {sharingKey && detail && sharingKey === detail.space + '/' + detail.id && <ShareLinkDialog entry={detail} relayUrl={shareRelayUrl}
      onOpenRelaySettings={() => { setSharingKey(null); setDialog('share-link-settings') }} onClose={() => setSharingKey(null)} />}
    {(dialog === 'security' || dialog === 'share-link-settings' || dialog === 'entry-history-settings' || dialog === 'vault-audit') && <SecuritySettingsDialog key={dialog}
      auditOnly={dialog === 'vault-audit'} openShareRelay={dialog === 'share-link-settings'} openEntryHistory={dialog === 'entry-history-settings'}
      staffDevices={{ label: staffDevicesLabel, description: isOwner ? t('招待・退職・端末の管理') : t('共有された項目と管理者移譲の受け取り'), onOpen: openStaffDevices }}
      signingTime={isTauri() && syncConfigured ? { hours: signingHours, change: (next) => {
        try { saveSigningHours(next); setSigningHours(next) }
        catch { setNotice(t('ロックの設定を保存できませんでした')) }
      } } : undefined}
      onOpenSync={() => setDialog('sync')} onOpenCodeWorks={isTauri() ? () => setDialog('codeworks') : undefined} onOpenUnlockKeyChange={() => setDialog('change-unlock-key')} entries={usableEntries} travelMode={travelMode} onTravelModeRequest={() => setDialog('travel-mode')} onEmergencyKitRequest={() => void openEmergencyKit()} onActivityLogRequest={() => void openActivityLog()} onWindowsPasskeyRequest={isTauri() ? openWindowsPasskey : undefined} emergencyAccess={emergencyAccess} onEmergencyAccessRequest={() => setDialog('emergency-access')} onEmergencyAccessRevoke={revokeEmergencyAccess} siteBreaches={siteBreaches} twoFactor={twoFactorSites} listAuto={publicListAuto} onListAutoChange={setPublicListAuto} breachAlert={breachAlertOn} onBreachAlertChange={setBreachAlertOn} clipboardClear={clipboardClear} onClipboardClearChange={(choice) => void changeClipboardClear(choice)} emailBreachWatch={emailBreachWatch} emailBreachTransport={isTauri() ? desktopHibpTransport : undefined} onEmailBreachWatchChange={changeEmailBreachWatch} lockWithComputer={lockWithComputer} onLockWithComputerChange={isTauri() ? (next) => { setLockWithComputer(next); try { saveLockWithComputer(next) } catch { setNotice(t('ロックの設定を保存できませんでした')) } } : undefined} value={autoLockMinutes} onOpenEntry={openAuditEntry} desktopControls={isTauri()}
      windowsHello={isTauri() ? { enabled: windowsHelloEnabled, availability: windowsHelloAvailability,
        unavailableReason: windowsHelloAvailability === 'unavailable' ? t('Windows Hello の鍵の置き場を開けません。Windows の設定で指紋・顔・PIN を登録してください。') : undefined,
        onEnable: enableWindowsHello, onDisable: disableWindowsHello } : undefined}
      onAuditIgnore={changeAuditIgnore} onUpgradeHttps={upgradeEntryHttps} onMergeDuplicate={mergeDuplicateEntries} canMergeShared={canWriteShared} entryHistory={entryHistoryControl}
      spaceProfileSettings={<SpaceProfileSettings profiles={spaceProfiles} canWriteShared={canWriteShared} onSave={changeSpaceProfile} />}
      autoBackupSettings={isTauri() ? <AutoBackupSettingsPanel settings={autoBackup} onChange={storeAutoBackup} onPickFolder={() => void pickAutoBackupFolder()} onRestore={restoreSavedVault} picking={autoBackupPicking} /> : undefined}
      shareRelaySetting={<ShareRelaySetting value={shareRelayUrl} onSave={(next) => { try { setShareRelayUrl(saveShareRelayUrl(next)) } catch { throw new Error(t('共有リンクの置き場を保存できませんでした')) } }} />}
      equivalentDomainsSetting={<EquivalentDomainsSetting value={equivalentDomains} onSave={changeEquivalentDomains} />}
      securityKeySetting={session ? <SecurityKeySetting target={{ vaultId: session.shared.envelope.vaultId, userId: session.identity.userId }} /> : undefined}
      myNumberCardSetting={session ? <MyNumberCardSetting target={{ vaultId: session.shared.envelope.vaultId, userId: session.identity.userId }} relayUrl={shareRelayUrl} /> : undefined}
      companySigningSetting={session && canWriteShared && isTauri() && /Windows/i.test(navigator.userAgent)
        ? <Suspense fallback={null}>
          <CompanySigningSettings key={session.identity.organizationId + '/' + session.identity.userId}
            organizationId={session.identity.organizationId} userId={session.identity.userId} />
        </Suspense> : undefined}
      onSearch={(target, query) => { switchSpace(target); setSearch(query); setDialog(null) }} onCountDeleted={countRecentlyDeleted} onChange={(value) => { setAutoLockMinutes(value); try { saveAutoLockMinutes(value) } catch { setNotice(t('自動ロック設定を保存できませんでした')) } }} onClose={() => setDialog(null)} />}
    {dialog === 'change-unlock-key' && <ChangeUnlockKeyDialog onChange={changeCurrentUnlockKey} onClose={() => setDialog(null)} />}
    {sshAgentRequest && <SshAgentApprovalDialog request={sshAgentRequest} onAllow={() => void answerSshAgent(true)} onDeny={() => void answerSshAgent(false)} />}
    {appPairing && <AppPairingApprovalDialog key={appPairing.pairingId} pairing={appPairing} busy={appPairingBusy} onDecision={(approve) => void answerAppPairing(appPairing, approve)} />}
    {appHandoffSelections[0] && <AppHandoffSelectionDialog selection={appHandoffSelections[0]}
      onDismiss={() => {
        const closed = appHandoffSelections[0]!
        if (closed.signature) void desktopAppHandoffPumpRef.current?.decline(closed.signature.appId, closed.handoffId)
        setAppHandoffSelections(current => current.filter(item => item.handoffId !== closed.handoffId))
      }}
      onSelect={(credentialId, apiId) => void selectAppHandoffCredential(appHandoffSelections[0]!, credentialId, apiId)} />}
    {probeApproval && !dialog && !repromptRequest && !appPairing && !appHandoffSelections[0] && !sshAgentRequest && !passkeyRequest &&
      <SshProbeApprovalDialog key={probeApproval.requests[0]?.requestHandle} approval={probeApproval}
        entryTitle={probeEntry?.title} busy={probeBusy} onDecision={(approve) => answerProbe(probeApproval, approve)} />}
    {passkeyRequest && <PasskeyRequestDialog key={passkeyRequest.request_id} request={passkeyRequest} candidates={passkeyCandidates}
      onCreate={() => createRequestedPasskey(passkeyRequest)} onUse={(entry) => signWithRequestedPasskey(passkeyRequest, entry)}
      onFallback={() => fallbackPasskeyRequest(passkeyRequest, 'dismissed')} />}
    {pwaUpdate?.needRefresh && <UpdatePrompt onUpdate={() => void pwaUpdate.updateServiceWorker(true)} onDismiss={() => pwaUpdate.setNeedRefresh(false)} />}
    <ReleaseNotice />
    {!online && <div className="offline-banner"><WifiOff size={16} />{t('オフラインです。変更は端末に保存し、接続後に同期します。')}</div>}
    {trashUndo ? <div className="notice-toast trash-undo">
      <span role="status">{notice || trashUndo.message}</span>
      <button type="button" className="secondary" onClick={() => void restoreDeleted(trashUndo.space, trashUndo.ids)}>{t('元に戻す')}</button>
    </div> : notice && <VaultStatusNotice message={notice} />}
    <QuickAccessHost locked={false} entries={viewEntries} autoTypeEntries={autoTypeEntries} canUseReference={canUseReference} onUsed={entry => noteEntryUse(entry.id)}
      needsReprompt={(entry, action) => quickActionNeedsReprompt(entry, action, repromptGrants.current)} />
    {repromptRequest && <RepromptDialog key={`${repromptRequest.entry.space}/${repromptRequest.entry.id}`} title={repromptRequest.entry.title}
      onPassphrase={async (passphrase, keyFile) => {
        const current = sessionRef.current
        if (!current || !await verifyRepromptPassphrase(passphrase, keyFile, current.shared.envelope, current.identity.userId)) return false
        if (sessionRef.current !== current) return false
        passReprompt(repromptRequest)
        return true
      }}
      onWindowsHello={windowsHelloEnabled && windowsHelloTarget ? async () => {
        const current = sessionRef.current
        if (!current) return false
        const ok = await confirmWithWindowsHello(windowsHelloTarget, (userKek) => verifyUserKekForEnvelope(userKek, current.shared.envelope, current.identity.userId))
        if (!ok || sessionRef.current !== current) return false
        passReprompt(repromptRequest)
        return true
      } : undefined}
      onClose={() => setRepromptRequest(null)} />}
    {passkeyCheck && <RepromptDialog title={passkeyCheck.rpId} label={t('パスキーを使う前の本人確認')}
      hint={t('このサイトは、パスキーを使う前の本人確認を求めています。金庫パスフレーズと key ファイルで確かめてください。設定で Windows Hello を有効にすると、次からは Windows Hello で確かめられます。')}
      onPassphrase={async (passphrase, keyFile) => {
        const current = sessionRef.current
        if (!current || !await verifyRepromptPassphrase(passphrase, keyFile, current.shared.envelope, current.identity.userId)) return false
        if (sessionRef.current !== current) return false
        passkeyCheck.settle(true)
        setPasskeyCheck(null)
        return true
      }}
      onClose={() => { passkeyCheck.settle(false); setPasskeyCheck(null) }} />}
  </div></CustomIconContext.Provider>
}

export default App
