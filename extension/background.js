import { digitBoxes, digitLength, extraFieldValue, planExtraFields } from "./extra-fields.js";
import { SiteRotationTickets, fillSiteRotation } from './site-rotation.js';
import { generatePasswordForRules, parsePasswordRules, passwordRulesForHostname } from './password-rules.js';
import {
  DEFAULT_BROKER_URL,
  authenticatedBrokerFetch,
  normalizeAppOrigin,
  classifyAutofillUrl,
  exactAllowedPageMatch,
  NATIVE_BOOTSTRAP_REQUEST,
  NATIVE_INTEGRATION_TOKEN_VERSION,
  tokenFromNativeAnswer,
  handoffCandidates,
  isLoopbackDeliverUrl,
  isValidIntegrationToken,
  nextBootstrapTry,
  settingsWithBootstrapToken,
  lookalikeVaultEntries,
  metadataForActiveOrigin,
  normalizeLoopbackBrokerUrl,
  passkeyRpIdMatches,
  usernameHint,
  validateCredential,
  validateFillItem,
} from "./security.js";
import { AUTO_TYPE_LIMITS, autoTypeRuleMatchesUrl, validateAutoTypeRules, validateIdpOrigins } from "./auto-type.js";
import {
  abortExecution, acceptObservedDocument, beginTransition, completeWithoutSubmit, createAutoTypeExecution,
  firstInsertPurpose, requestSubmitConfirmation, resolveSubmitConfirmation, stageInputSteps, stageSubmitStep, trackWindow,
} from "./auto-type-session.js";
import { generateTotpCode } from "./totp.js";
import { reloadIfFilesReplaced } from "./self-reload.js";
import { DESKTOP_SESSION_ALARM, createDesktopSessionRequestGate } from './desktop-session.js';
import { TOTP_AFTER_FILL_STORE, TOTP_AFTER_FILL_SETTINGS_STORE, forgetTotpAfterFill, markTotpAfterFillCopied, normalizeTotpAfterFillSettings, pendingTotpAfterFill, pruneTotpAfterFill, rememberTotpAfterFill } from "./totp-after-fill.js";
import { RECORD_LIMITS, buildMacroFromRecording, insertLateStageClose, isCompletionDocument, isRecordingExpired, scopeUrlOf, summarizeRecording } from "./auto-type-record.js";
import { HANDOFF_GRANT_KEY, createHandoff } from "./background/handoff.js";
// A person approves once before a further local app may connect to the vault.
import { createAppPairing } from "./background/app-pairing.js";
import { generateMailboxPassword } from "./password-rotation.js";
import { validateAppGrants } from "./app-grant.js";
import { FILL_USES_STORE, appendFillUse } from "./fill-uses.js";
import { checkUseOnlyCapsule, generateFillKeyPair, openUseOnlyCapsuleWeb, openUseOnlyCatalogWeb, useOnlyCandidates as findUseOnlyCandidates, validateUseOnlyItems } from "./use-only.js";
import { partitionSignInWithMatches, signInWithNotice } from "./sign-in-with.js";
import { equivalentSiteScore } from "./equivalent-domains.js";
import { STRIPE_PAYMENT_ORIGIN, checkStripeFrames, fillStripeFrames, observeStripeFrames, stripePaymentDocuments } from "./stripe-frame.js";
import "./password-capture-feedback.js";
import { acknowledgePasswordCaptureFailureNotice, capturePasswordCaptureFailureNoticeContextIsCurrent, createPasswordCaptureFailureNotice, createPasswordCaptureFailureNoticeContext, createPasswordCaptureFailureNoticeMemory, createPasswordCaptureOriginInvalidationMemory, discardPasswordCaptureFailureNoticesBefore, discardPasswordCaptureFailureNoticesForOrigins, discardPasswordCaptureFailureNoticesForTabAtOrigin, invalidatePasswordCaptureFailureNoticeContext, markPasswordCaptureFailureNoticeReady, passwordCaptureOriginStopTargetMatches, prunePasswordCaptureFailureNotices, queuePasswordCaptureFailureNotice, readPasswordCaptureFailureNotice, removePasswordCaptureFailureNotice } from "./password-capture-failure-notice.js";
import { encryptPasswordCaptureEnvelope, mayDeliverPasswordCapture, passwordCaptureReviewMetadata, selectedPasswordCapture } from "./password-capture-envelope.js";
import { acknowledgePasswordCaptureLossNotice, collectPasswordCaptureQueueLossNotices, collectPasswordCaptureStartupLossNotices, createPasswordCaptureBufferKey, decryptLockedPasswordCapture, encryptLockedPasswordCapture, hasPasswordCaptureQueueCandidate, isPasswordCaptureVaultTab, readPasswordCaptureLossNotice } from "./password-capture-buffer.js";
import { createPasswordCaptureOriginStore, mergeGrantedPasswordCaptureOrigins, passwordCaptureInitializationTabIds, registerGrantedPasswordCaptureOrigins } from "./password-capture-permissions.js";
import { errorMessage } from "./errors.js";
import { t } from "./i18n.js";
import { createDesktopConnection } from "./desktop-connection.js";

const SESSION_KEY = "unlockedVaultSession";
const desktopSessionGate = createDesktopSessionRequestGate();
// Opaque use_only rows (titles, allowed origins, capsules sealed to this extension's key). No value in the clear.
const USE_ONLY_ITEMS_KEY = "useOnlyItems";
const SESSION_LIFECYCLE_LOCK = "key-vault-session-lifecycle";
const SETTINGS_KEY = "keyVaultSettings";
const PENDING_KEY = "aiBrokerPending";
const POLL_ALARM = "keyVaultBrokerPoll";
const PASSWORD_CAPTURE_EXPIRY_ALARM = "keyVaultPasswordCaptureExpiry";
const MAX_CREDENTIALS = 5000;
const MAX_FILL_ITEMS = 5000;
const MAX_SESSION_MS = 15 * 60 * 1000;
const APPROVAL_MS = 60 * 1000;
const AUTO_TYPE_NOTICE_KEY = "autoTypeNotice";
const NATIVE_FILL_HOST = 'link.ryuko.keyvault.fill';

const AUTO_TYPE_SUBMIT_KEY = "autoTypeSubmitPending";
const PASSWORD_CAPTURE_ORIGINS_KEY = "passwordCaptureOrigins";
const PASSWORD_CAPTURE_SESSION_KEY = "passwordCaptureSession";
const PASSWORD_CAPTURE_LAST_OWNER_KEY = "passwordCaptureLastOwner";
const PASSWORD_CAPTURE_QUEUE_KEY = "passwordCaptureQueue";
const PASSWORD_CAPTURE_LOCKED_QUEUE_KEY = "passwordCaptureLockedQueue";
const PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY = "passwordCaptureRestartLossNotices";
const PASSWORD_CAPTURE_FAILURE_NOTICES_KEY = "passwordCaptureFailureNotices";
const PASSWORD_CAPTURE_ORIGIN_INVALIDATION_PREFIX = "passwordCaptureOriginInvalidation:";
const pendingPasswordCaptureFailureNoticeContexts = new Map();
const PASSWORD_CAPTURE_VAULT_BINDING_KEY = "passwordCaptureVaultBinding";
const PASSWORD_CAPTURE_SCRIPT_ID = "keyVaultPasswordCapture";
const PASSWORD_CAPTURE_TTL_MS = 10 * 60 * 1000;
const PASSWORD_CAPTURE_QUEUE_LIMIT = 10;
const PASSWORD_CAPTURE_LIMIT_NOTIFICATION_PREFIX = "key-vault-password-capture-limit-";
const PASSWORD_CAPTURE_CONNECT_NOTIFICATION_PREFIX = "key-vault-password-capture-connect-";
const PASSWORD_CAPTURE_FAILED_NOTIFICATION_PREFIX = "key-vault-password-capture-failed-";
const PASSWORD_CAPTURE_STATE_LOCK = "key-vault-password-capture-registration";
const passwordCaptureFailureNoticeMemory = createPasswordCaptureFailureNoticeMemory();
const passwordCaptureOriginInvalidationMemory = createPasswordCaptureOriginInvalidationMemory();
function passwordCaptureOriginInvalidationEntries(items) {
  const entries = new Map();
  for (const item of Array.isArray(items) ? items : []) {
    const id = item?.id ?? item?.noticeId;
    if (typeof id !== "string" || !/^[A-Za-z0-9_-]{1,128}$/u.test(id)) continue;
    const key = `${PASSWORD_CAPTURE_ORIGIN_INVALIDATION_PREFIX}${id}`;
    entries.set(key, item);
  }
  return [...entries];
}
async function persistPasswordCaptureOriginInvalidationMarkers() {
  const entries = passwordCaptureOriginInvalidationEntries(passwordCaptureOriginInvalidationMemory.invalidatedItems())
    .map(([key, item]) => [key, item.expiresAt]);
  if (entries.length) await chrome.storage.session.set(Object.fromEntries(entries));
}
async function restorePasswordCaptureOriginInvalidationMarkers(items) {
  const entries = passwordCaptureOriginInvalidationEntries(items);
  if (!entries.length) return true;
  const now = Date.now();
  let stored;
  try {
    stored = await chrome.storage.session.get(entries.map(([key]) => key));
  } catch {
    return false;
  }
  const restore = [];
  const expiredKeys = [];
  for (const [key, item] of entries) {
    const markerExpiresAt = stored[key];
    if (!Number.isFinite(markerExpiresAt)) continue;
    if (markerExpiresAt <= now || item.expiresAt <= now) expiredKeys.push(key);
    else restore.push(item);
  }
  if (expiredKeys.length) await chrome.storage.session.remove(expiredKeys).catch(() => undefined);
  passwordCaptureOriginInvalidationMemory.restoreInvalidatedItems(restore, now);
  return true;
}
async function removePasswordCaptureOriginInvalidationMarkers(items) {
  const keys = passwordCaptureOriginInvalidationEntries(items).map(([key]) => key);
  if (keys.length) await chrome.storage.session.remove(keys).catch(() => undefined);
}
let passwordCaptureBufferKey = null;
let passwordCaptureBufferReady = null;
function ensurePasswordCaptureBufferReady() {
  if (!passwordCaptureBufferReady) {
    passwordCaptureBufferReady = navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
      const stored = await chrome.storage.session.get([PASSWORD_CAPTURE_LOCKED_QUEUE_KEY, PASSWORD_CAPTURE_QUEUE_KEY,
        PASSWORD_CAPTURE_SESSION_KEY, PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY, SESSION_KEY]);
      const now = Date.now();
      const vaultSession = stored[SESSION_KEY];
      const liveVaultSession = isLiveVaultSession(vaultSession);
      const lossNotices = collectPasswordCaptureStartupLossNotices(stored[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY],
        stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY], stored[PASSWORD_CAPTURE_QUEUE_KEY], stored[PASSWORD_CAPTURE_SESSION_KEY], liveVaultSession, now);
      const update = { [PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]: lossNotices, [PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]: [] };
      if (!liveVaultSession) update[PASSWORD_CAPTURE_QUEUE_KEY] = [];
      await chrome.storage.session.set(update);
    }).catch(error => {
      passwordCaptureBufferReady = null;
      throw error;
    });
  }
  return passwordCaptureBufferReady;
}
void ensurePasswordCaptureBufferReady().catch(() => undefined);
const IDP_ORIGIN_SCORE = 70;
const approvalHandles = new Map();
const PAGE_UI_TTL_MS = 2 * 60 * 1000;
const PASSWORD_SAVING_OFFER_SEEN_KEY = "passwordSavingInlineOfferSeen";
const pageUiContexts = new Map();

function prunePageUiContexts(now = Date.now()) {
  for (const [token, context] of pageUiContexts) if (context.expiresAt <= now) pageUiContexts.delete(token);
}

async function topPageUiContext(token) {
  prunePageUiContexts();
  const context = pageUiContexts.get(token);
  if (!context) return null;
  const captured = await captureTopDocument(context.tabId).catch(() => null);
  if (!captured || captured.documentId !== context.documentId || captured.url !== context.url) {
    pageUiContexts.delete(token);
    return null;
  }
  return context;
}

function isPageUiFrameSender(sender, context) {
  const extensionUrl = new URL(chrome.runtime.getURL("/"));
  const pageUiUrl = `${extensionUrl.protocol}//${extensionUrl.host}/page-ui.html?mode=`;
  return sender.id === chrome.runtime.id && sender.tab?.id === context.tabId &&
    // page-ui.html is web-accessible only through its per-session dynamic URL (runtime.getURL returns that), but
    // the document it opens is reported under the fixed extension id, so compare against the fixed form.
    typeof sender.url === "string" && sender.url.startsWith(pageUiUrl);
}

function isPageUiHostSender(sender, context) {
  return sender.id === chrome.runtime.id && sender.tab?.id === context.tabId && sender.frameId === 0 &&
    sender.documentId === context.documentId && sender.url === context.url;
}

let passwordRuleResourcesPromise;
function passwordRuleResources() {
  passwordRuleResourcesPromise ??= fetch(chrome.runtime.getURL('resources/password-rules/password-rules.json'))
    .then(response => {
      if (!response.ok) throw new Error(`password rule resource: ${response.status}`);
      return response.json();
    });
  return passwordRuleResourcesPromise;
}
const GENERATED_CAPTURES_KEY = "generatedPasswordCaptures";

async function passwordDigest(value) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
  return Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
}

async function generatedPasswordCaptures() {
  const stored = await chrome.storage.session.get(GENERATED_CAPTURES_KEY);
  const rows = Array.isArray(stored[GENERATED_CAPTURES_KEY]) ? stored[GENERATED_CAPTURES_KEY] : [];
  const now = Date.now();
  return rows.filter(row => row && typeof row.id === "string" && typeof row.origin === "string" &&
    Number.isSafeInteger(row.tabId) && typeof row.digest === "string" && Number.isFinite(row.expiresAt) && row.expiresAt > now);
}

/** The candidate id holding the value generated in this tab for this origin, when `password` is that value. */
async function generatedPasswordCaptureId(tabId, origin, password) {
  const row = (await generatedPasswordCaptures()).find(item => item.tabId === tabId && item.origin === origin);
  return row && row.digest === await passwordDigest(password) ? row.id : null;
}

/**
 * Makes a password for the new-password fields under the inline menu, writes it into them and queues it as a save
 * candidate at once, so an account is never left with a value nobody kept (a script-driven sign-up is never seen
 * as a form submission). A second press in the same tab replaces the first candidate.
 */
async function generateNewPassword(context) {
  const origins = await passwordCaptureOrigins();
  if (!origins.includes(context.origin) || !(await chrome.permissions.contains({ origins: [`${context.origin}/*`] }))) {
    return { ok: false, error: "SITE_NOT_ALLOWED" };
  }
  let url;
  try { url = new URL(context.url); } catch { return { ok: false, error: "PASSWORD_RULES_UNAVAILABLE", message: t("サイトのURLを読めません。") }; }
  const known = context.passwordRules ? null : passwordRulesForHostname(await passwordRuleResources().catch(() => null), url.hostname);
  const rules = parsePasswordRules(context.passwordRules || known?.rules || '', {
    minimumLength: context.minimumLength,
    maximumLength: context.maximumLength,
    pattern: context.pattern,
  });
  let password;
  try { password = generatePasswordForRules(rules); }
  catch (reason) {
    return { ok: false, error: "PASSWORD_RULES_UNSATISFIABLE",
      message: reason instanceof Error ? reason.message : t("サイトの規則を満たせません。") };
  }
  const filled = await chrome.tabs.sendMessage(context.tabId, { type: "KV_PAGE_UI_FILL_NEW_PASSWORD", token: context.token, password },
    { documentId: context.documentId }).catch(() => null);
  if (filled?.ok !== true || typeof filled.username !== "string") return { ok: false, error: "FILL_FAILED" };
  const previous = (await generatedPasswordCaptures()).find(row => row.tabId === context.tabId && row.origin === context.origin);
  const id = previous?.id ?? crypto.randomUUID();
  const queued = await queuePasswordCapture({ id, origin: context.origin, tabId: context.tabId, documentId: context.documentId,
    username: filled.username.slice(0, 512), password, passwordKind: "new", capturedAt: Date.now() }).catch(() => ({ ok: false, error: "CAPTURE_FAILED" }));
  if (queued.ok !== true) {
    // Nothing may stay in the page that Key Vault did not keep.
    await chrome.tabs.sendMessage(context.tabId, { type: "KV_PAGE_UI_CLEAR_NEW_PASSWORD", token: context.token, password },
      { documentId: context.documentId }).catch(() => undefined);
    return { ok: false, error: queued.error ?? "CAPTURE_FAILED" };
  }
  const rows = (await generatedPasswordCaptures()).filter(row => !(row.tabId === context.tabId && row.origin === context.origin));
  rows.push({ id, tabId: context.tabId, origin: context.origin, digest: await passwordDigest(password), expiresAt: Date.now() + PASSWORD_CAPTURE_TTL_MS });
  await chrome.storage.session.set({ [GENERATED_CAPTURES_KEY]: rows.slice(-20) });
  return { ok: true };
}

async function openInlinePageUi(sender, request = {}) {
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !Number.isSafeInteger(sender.tab?.id) ||
    typeof sender.documentId !== "string" || typeof sender.url !== "string") return { ok: false };
  let url;
  try { url = new URL(sender.url); } catch { return { ok: false }; }
  if (url.protocol !== "https:" || sender.origin !== url.origin || sender.documentLifecycle === "prerender") return { ok: false };
  const captured = await captureTopDocument(sender.tab.id).catch(() => null);
  if (!captured || captured.documentId !== sender.documentId || captured.url !== sender.url) return { ok: false };
  const tab = await chrome.tabs.get(sender.tab.id).catch(() => null);
  if (!tab?.active) return { ok: false };
  for (const [existingToken, context] of pageUiContexts) {
    if (context.kind === "inline" && context.tabId === sender.tab.id) pageUiContexts.delete(existingToken);
  }
  const token = crypto.randomUUID();
  pageUiContexts.set(token, { token, kind: "inline", tabId: sender.tab.id, documentId: sender.documentId,
    url: sender.url, origin: url.origin, expiresAt: Date.now() + PAGE_UI_TTL_MS, gateProof: null, gateExpiresAt: 0,
    newPassword: request?.newPassword === true,
    passwordRules: typeof request?.passwordRules === "string" ? request.passwordRules.slice(0, 2048) : "",
    minimumLength: Number.isSafeInteger(request?.minimumLength) && request.minimumLength > 0 ? request.minimumLength : undefined,
    maximumLength: Number.isSafeInteger(request?.maximumLength) && request.maximumLength > 0 ? request.maximumLength : undefined,
    pattern: typeof request?.pattern === "string" ? request.pattern.slice(0, 512) : "" });
  return { ok: true, token };
}

async function browserSavingOfferIsDue() {
  const stored = await chrome.storage.local.get(PASSWORD_SAVING_OFFER_SEEN_KEY);
  if (stored[PASSWORD_SAVING_OFFER_SEEN_KEY] === true) return false;
  const permission = { permissions: ["privacy"] };
  if (await chrome.permissions.contains(permission)) {
    const api = chrome.privacy?.services?.passwordSavingEnabled;
    if (!api) return false;
    const setting = await api.get({}).catch(() => null);
    if (!setting?.value || !["controlled_by_this_extension", "controllable_by_this_extension"].includes(setting.levelOfControl)) return false;
  }
  await chrome.storage.local.set({ [PASSWORD_SAVING_OFFER_SEEN_KEY]: true });
  return true;
}

async function pageUiData(request, sender) {
  const context = await topPageUiContext(request.token);
  if (!context || !isPageUiFrameSender(sender, context)) return { ok: false };
  if (context.kind === "capture") {
    return { ok: true, title: context.title, username: context.username,
      offerBrowserSaving: await browserSavingOfferIsDue().catch(() => false) };
  }
  // A sign-up or change field is offered a new password, not the saved sign-ins.
  if (context.newPassword) return { ok: true, generate: true, origin: context.origin, candidates: [] };
  const session = await getLiveSession();
  if (!session) return { ok: true, locked: true };
  const credentials = matchingCredentials(session, context.url)
    .filter(({ credential }) => credential.browserFill?.mode !== "never")
    .map(({ credential }) => ({ id: credential.id, kind: "credential", title: credential.title, username: credential.username }));
  const useOnly = findUseOnlyCandidates(await storedUseOnlyItems(), context.url)
    .map(candidate => ({ id: candidate.entryRef, kind: "use-only", title: candidate.title, username: "" }));
  return { ok: true, candidates: [...credentials, ...useOnly] };
}

async function pageUiGate(request, sender) {
  const context = await topPageUiContext(request.token);
  if (!context || !isPageUiHostSender(sender, context)) return { ok: false };
  const proof = crypto.randomUUID();
  context.gateProof = proof;
  context.gateExpiresAt = Date.now() + 1500;
  return { ok: true, proof };
}

async function discardPageCapture(context) {
  const removed = await navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    const stored = await chrome.storage.session.get([PASSWORD_CAPTURE_QUEUE_KEY, PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]);
    const queue = Array.isArray(stored[PASSWORD_CAPTURE_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_QUEUE_KEY] : [];
    const locked = Array.isArray(stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY] : [];
    const matches = item => item?.id === context.candidateId && item.tabId === context.tabId && item.origin === context.origin;
    if (!queue.some(matches) && !locked.some(matches)) return false;
    await chrome.storage.session.set({
      [PASSWORD_CAPTURE_QUEUE_KEY]: queue.filter(item => !matches(item)),
      [PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]: locked.filter(item => !matches(item)),
    });
    return true;
  });
  if (removed) {
    await clearPasswordCaptureNotification(context.tabId, context.candidateId);
    await clearPasswordCaptureLimitNotificationsIfAvailable();
  }
  return removed;
}

async function pageUiAction(request, sender) {
  const context = await topPageUiContext(request.token);
  if (!context || !isPageUiFrameSender(sender, context) || typeof request.proof !== "string" ||
    request.proof !== context.gateProof || context.gateExpiresAt < Date.now()) return { ok: false, error: "NOT_VISIBLE" };
  context.gateProof = null;
  context.gateExpiresAt = 0;
  if (context.kind === "inline" && context.newPassword && (request.action === "generate" || request.action === "enable-capture")) {
    if (request.action === "enable-capture") {
      // The frame asked for the site permission in the person's click; this records the site as allowed to save.
      const enabled = await setPasswordCaptureOrigin(context.tabId, context.origin, true);
      if (enabled?.ok !== true) return { ok: false, error: enabled?.error ?? "SITE_NOT_ALLOWED" };
      // The registered capture script starts with the next page; this sign-up page must see its own submission too.
      await chrome.scripting.executeScript({ target: { tabId: context.tabId, documentIds: [context.documentId] },
        files: ["password-capture-fields.js", "password-capture-feedback.js", "password-capture-content.js"] }).catch(() => undefined);
    }
    return generateNewPassword(context);
  }
  if (context.kind === "inline" && request.action === "open-vault") return { ok: await openPasswordCaptureVault() };
  if (context.kind === "inline" && request.action === "fill") {
    if (request.candidateKind === "credential") return fillCredential({ tabId: context.tabId, documentId: context.documentId,
      credentialId: request.candidateId });
    if (request.candidateKind === "use-only") return fillUseOnly({ tabId: context.tabId, documentId: context.documentId,
      entryRef: request.candidateId });
    return { ok: false, error: "CANDIDATE_MISMATCH" };
  }
  if (context.kind !== "capture") return { ok: false };
  if (request.action === "save") return { ok: await openPasswordCaptureVault() };
  if (request.action === "dismiss") return { ok: await discardPageCapture(context) };
  if (request.action === "never") {
    const stopped = await setPasswordCaptureOrigin(context.tabId, context.origin, false);
    return { ok: stopped?.ok === true };
  }
  return { ok: false };
}

async function pageUiUnavailable(request, sender) {
  prunePageUiContexts();
  const context = pageUiContexts.get(request.token);
  if (context) {
    if (context.kind !== "capture" || !isPageUiHostSender(sender, context)) return { ok: false };
    pageUiContexts.delete(request.token);
    await announcePasswordCaptureCandidate(context.tabId, context.candidateId);
    return { ok: true };
  }
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !Number.isSafeInteger(sender.tab?.id) ||
    typeof sender.documentId !== "string" || typeof sender.url !== "string" || !sender.url.startsWith("https://")) return { ok: false };
  let senderOrigin;
  try { senderOrigin = new URL(sender.url).origin; } catch { return { ok: false }; }
  const stored = await chrome.storage.session.get([PASSWORD_CAPTURE_QUEUE_KEY, PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]);
  const pending = [stored[PASSWORD_CAPTURE_QUEUE_KEY], stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]]
    .flatMap(queue => Array.isArray(queue) ? queue : [])
    .filter(item => item?.tabId === sender.tab.id && item.origin === senderOrigin && typeof item.id === "string" && item.expiresAt > Date.now());
  if (!pending.length) return { ok: false };
  await announcePasswordCaptureCandidate(sender.tab.id, pending.at(-1).id);
  return { ok: true };
}

async function createCapturePageUi(tabId, candidateId, username, sourceDocumentId, sourceOrigin) {
  const deadline = Date.now() + 1200;
  let captured = null;
  do {
    const observed = await captureTopDocument(tabId).catch(() => null);
    if (!observed) {
      await sleep(50);
      continue;
    }
    captured = observed;
    if (captured.documentId !== sourceDocumentId) break;
    await sleep(50);
  } while (Date.now() < deadline);
  if (!captured) return null;
  let url;
  try { url = new URL(captured.url); } catch { return null; }
  if (url.protocol !== "https:" || url.origin !== sourceOrigin) return null;
  const token = crypto.randomUUID();
  const context = { token, kind: "capture", tabId, documentId: captured.documentId, url: captured.url,
    origin: sourceOrigin, candidateId, title: url.hostname, username: String(username).slice(0, 512),
    expiresAt: Date.now() + PAGE_UI_TTL_MS, gateProof: null, gateExpiresAt: 0 };
  pageUiContexts.set(token, context);
  return context;
}
// In-flight multi-stage Auto-Type executions live in storage.session (executionId -> frozen state from
// auto-type-session.js) so they survive the worker suspending while a stage waits for the human's click.
const EXECUTIONS_KEY = "autoTypeExecutions";

// "Recently used": remember which item was filled so the vault app can record it (ids and instants only).
const FILL_USES_LOCK = "key-vault-fill-uses";
async function recordFillUse(id) {
  await navigator.locks.request(FILL_USES_LOCK, async () => {
    const stored = await chrome.storage.session.get(FILL_USES_STORE);
    await chrome.storage.session.set({ [FILL_USES_STORE]: appendFillUse(stored[FILL_USES_STORE], id, new Date().toISOString()) });
  }).catch(() => undefined);
}

/** Hands the recorded uses to the vault app and clears them; the app keeps them in its own memory until saved. */
async function takeFillUses() {
  return navigator.locks.request(FILL_USES_LOCK, async () => {
    const stored = await chrome.storage.session.get(FILL_USES_STORE);
    await chrome.storage.session.remove(FILL_USES_STORE);
    return { ok: true, uses: appendFillUse(stored[FILL_USES_STORE], "", "") };
  });
}

async function scrubFillItem(session, itemId, keepSecurityCode) {
  return updateVaultSessionIfCurrent(session, (current) => ({
    ...current,
    fillItems: (current.fillItems ?? []).flatMap((item) => {
      if (item.id !== itemId) return [item];
      if (!keepSecurityCode) return [];
      const fields = item.fields.filter((field) => field.purpose === "card-cvc");
      return fields.length > 0 ? [{ ...item, fields }] : [];
    }),
  }));
}

async function allExecutions() {
  const stored = await chrome.storage.session.get(EXECUTIONS_KEY);
  return stored[EXECUTIONS_KEY] && typeof stored[EXECUTIONS_KEY] === "object" ? stored[EXECUTIONS_KEY] : {};
}

function isLiveVaultSession(session, now = Date.now()) {
  return Number.isFinite(session?.expiresAt) && session.expiresAt > now;
}

function isSameVaultSession(left, right) {
  if (!left || !right) return left === right;
  if (typeof left.sessionGeneration === "string" || typeof right.sessionGeneration === "string") {
    return left.sessionGeneration === right.sessionGeneration;
  }
  return Object.is(left.expiresAt, right.expiresAt);
}

async function storeNewVaultSession(session) {
  return navigator.locks.request(SESSION_LIFECYCLE_LOCK, async () => {
    await chrome.storage.session.set({ [SESSION_KEY]: session });
    return session;
  });
}

async function updateVaultSessionIfCurrent(expected, change) {
  return navigator.locks.request(SESSION_LIFECYCLE_LOCK, async () => {
    const stored = await chrome.storage.session.get(SESSION_KEY);
    const current = stored[SESSION_KEY];
    if (!isLiveVaultSession(current) || !isSameVaultSession(current, expected)) return null;
    const updated = change(current);
    if (!updated) return null;
    await chrome.storage.session.set({ [SESSION_KEY]: updated });
    return updated;
  });
}

async function getExecution(executionId) {
  return (await allExecutions())[executionId] ?? null;
}

async function setExecution(state) {
  const map = await allExecutions();
  // Merge any windows tracked concurrently (chrome.windows.onCreated) so a transition never loses one.
  const previous = map[state.executionId];
  const windowIds = previous ? [...new Set([...previous.windowIds, ...state.windowIds])] : state.windowIds;
  map[state.executionId] = { ...state, windowIds };
  await chrome.storage.session.set({ [EXECUTIONS_KEY]: map });
  return map[state.executionId];
}

async function deleteExecution(executionId) {
  const map = await allExecutions();
  delete map[executionId];
  await chrome.storage.session.set({ [EXECUTIONS_KEY]: map });
}

async function initialize() {
  // Firefox has no setAccessLevel: its storage.session is already limited to the extension's own pages,
  // which is what TRUSTED_CONTEXTS asks of Chromium. Without this guard initialize() stopped at line one.
  await chrome.storage.session.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });
  await chrome.alarms.create(POLL_ALARM, { periodInMinutes: 0.5 });
  await chrome.alarms.create(DESKTOP_SESSION_ALARM, { periodInMinutes: 0.5 });
  await refreshPasswordCaptureScripts().catch(() => undefined);
  await schedulePasswordCaptureExpiry();
  void isVaultLocked().then(updateBadge).catch(() => undefined);
  void chrome.storage.session.remove(BOOTSTRAP_RETRY_KEY).then(() => bootstrapBrokerToken()).catch(() => undefined);
  void reloadIfFilesReplaced().catch(() => undefined);
}

// Without the desktop app the native host never answers, so failed tries are spaced out.
const BOOTSTRAP_RETRY_KEY = "keyVaultBootstrapRetry";

async function bootstrapBrokerToken() {
  const settings = await getSettings();
  if (settings.integrationTokenVersion === NATIVE_INTEGRATION_TOKEN_VERSION && isValidIntegrationToken(settings.integrationToken)) return false;
  const baseUrl = normalizeLoopbackBrokerUrl(settings.brokerUrl) || DEFAULT_BROKER_URL;
  if (baseUrl !== DEFAULT_BROKER_URL) return false;
  const retry = (await chrome.storage.session.get(BOOTSTRAP_RETRY_KEY))[BOOTSTRAP_RETRY_KEY];
  if (retry && Date.now() < retry.notBefore) return false;
  const token = tokenFromNativeAnswer(
    await chrome.runtime.sendNativeMessage(NATIVE_FILL_HOST, NATIVE_BOOTSTRAP_REQUEST).catch(() => null),
  );
  if (!token) {
    await chrome.storage.session.set({ [BOOTSTRAP_RETRY_KEY]: nextBootstrapTry(retry, Date.now()) });
    return false;
  }
  const latest = await getSettings();
  if (latest.integrationTokenVersion !== settings.integrationTokenVersion || latest.integrationToken !== settings.integrationToken
      || latest.aiBrokerEnabled !== settings.aiBrokerEnabled || latest.brokerUrl !== settings.brokerUrl) return false;
  await chrome.storage.local.set({ [SETTINGS_KEY]: settingsWithBootstrapToken(latest, token, baseUrl) });
  return true;
}

chrome.runtime.onInstalled.addListener(() => void initialize());
chrome.runtime.onStartup.addListener(() => void initialize());

async function getSettings() {
  const result = await chrome.storage.local.get(SETTINGS_KEY);
  return {
    appOrigin: "",
    aiBrokerEnabled: false,
    brokerUrl: DEFAULT_BROKER_URL,
    integrationToken: "",
    ...(result[SETTINGS_KEY] ?? {}),
  };
}

function exactHttpsOrigin(value) {
  if (typeof value !== "string" || value.length > 2048) return "";
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password && !url.search && !url.hash && url.origin === value ? value : "";
  } catch {
    return "";
  }
}

async function passwordCaptureOrigins() {
  const stored = await chrome.storage.local.get(PASSWORD_CAPTURE_ORIGINS_KEY);
  const values = Array.isArray(stored[PASSWORD_CAPTURE_ORIGINS_KEY]) ? stored[PASSWORD_CAPTURE_ORIGINS_KEY] : [];
  return [...new Set(values.map(exactHttpsOrigin).filter(Boolean))].slice(0, 100);
}

const passwordCaptureOriginStore = createPasswordCaptureOriginStore({
  runExclusive: (action) => navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, action),
  readOrigins: passwordCaptureOrigins,
  writeOrigins: (origins) => chrome.storage.local.set({ [PASSWORD_CAPTURE_ORIGINS_KEY]: origins }),
});

registerGrantedPasswordCaptureOrigins({
  onAdded: chrome.permissions.onAdded,
  updateOrigins: passwordCaptureOriginStore.update,
  refresh: refreshPasswordCaptureScripts,
});

async function refreshPasswordCaptureScripts() {
  const registered = await chrome.scripting.getRegisteredContentScripts({ ids: [PASSWORD_CAPTURE_SCRIPT_ID] }).catch(() => []);
  if (registered.length > 0) await chrome.scripting.unregisterContentScripts({ ids: [PASSWORD_CAPTURE_SCRIPT_ID] });
  const origins = await passwordCaptureOrigins();
  const permitted = [];
  for (const origin of origins) {
    if (await chrome.permissions.contains({ origins: [`${origin}/*`] })) permitted.push(origin);
  }
  const revoked = origins.filter(origin => !permitted.includes(origin));
  if (revoked.length) {
    const mutation = await passwordCaptureOriginStore.update(async current => {
      const confirmedRevocations = [];
      for (const origin of revoked) {
        if (current.includes(origin) && !(await chrome.permissions.contains({ origins: [`${origin}/*`] }))) {
          confirmedRevocations.push(origin);
        }
      }
      return current.filter(origin => !confirmedRevocations.includes(origin));
    });
    for (const origin of mutation.removed) {
      await syncPasswordCaptureConsent([origin], false);
      await discardPasswordCaptureOrigin(origin);
    }
  }
  if (permitted.length > 0) await chrome.scripting.registerContentScripts([{
    id: PASSWORD_CAPTURE_SCRIPT_ID,
    matches: permitted.map((origin) => `${origin}/*`),
    js: ["password-capture-fields.js", "password-capture-feedback.js", "password-capture-content.js"],
    // A login can be sent before a slow page finishes loading; listen from the start of the document.
    runAt: "document_start",
    allFrames: false,
    persistAcrossSessions: true,
  }]);
  await syncPasswordCaptureConsent(permitted, true);
  await initializeGrantedPasswordCaptureTabs(permitted);
}

async function initializeGrantedPasswordCaptureTabs(origins) {
  for (const origin of origins) {
    if (exactHttpsOrigin(origin) !== origin || !(await chrome.permissions.contains({ origins: [`${origin}/*`] }))) continue;
    const tabs = await chrome.tabs.query({ url: `${origin}/*` }).catch(() => []);
    const tabIds = passwordCaptureInitializationTabIds(tabs, origin);
    for (const tabId of tabIds) {
      const current = await chrome.tabs.get(tabId).catch(() => null);
      if (!passwordCaptureInitializationTabIds([current], origin).includes(tabId)) continue;
      await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] },
        files: ["password-capture-fields.js", "password-capture-feedback.js", "password-capture-content.js"] }).catch(() => undefined);
    }
    await syncPasswordCaptureConsent([origin], true);
  }
}

// A page that starts after the user allowed its site asks for its consent; tabs.onUpdated only
// reports it once the page has finished loading, which can be after the login was sent.
async function passwordCaptureConsentForSender(sender) {
  if (sender.id !== chrome.runtime.id || !Number.isSafeInteger(sender.tab?.id) || sender.frameId !== 0) return { ok: false };
  let senderUrl;
  try { senderUrl = new URL(sender.url); } catch { return { ok: false }; }
  const origin = exactHttpsOrigin(senderUrl.origin);
  if (!origin || senderUrl.protocol !== "https:") return { ok: false };
  const enabled = (await passwordCaptureOrigins()).includes(origin) &&
    await chrome.permissions.contains({ origins: [`${origin}/*`] });
  return { ok: true, origin, enabled, expiresAt: enabled ? Number.MAX_SAFE_INTEGER : 0 };
}

async function syncPasswordCaptureConsent(origins, enabled) {
  const expiresAt = enabled ? Number.MAX_SAFE_INTEGER : 0;
  for (const origin of origins) {
    const tabs = await chrome.tabs.query({ url: `${origin}/*` }).catch(() => []);
    await Promise.all(tabs.filter(tab => Number.isSafeInteger(tab.id)).map(tab =>
      chrome.tabs.sendMessage(tab.id, { type: "KV_PASSWORD_CAPTURE_CONSENT", origin, enabled, expiresAt }).catch(() => undefined)));
  }
}

async function clearPasswordCaptureState() {
  await navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    const stored = await chrome.storage.session.get([PASSWORD_CAPTURE_SESSION_KEY, PASSWORD_CAPTURE_QUEUE_KEY,
      PASSWORD_CAPTURE_LOCKED_QUEUE_KEY, PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]);
    const queue = Array.isArray(stored[PASSWORD_CAPTURE_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_QUEUE_KEY] : [];
    const lockedQueue = Array.isArray(stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY] : [];
    const session = stored[PASSWORD_CAPTURE_SESSION_KEY];
    const notificationIds = new Set(queue
      .filter(item => Number.isSafeInteger(item?.tabId) && item.tabId >= 0 && typeof item.id === "string")
      .map(item => passwordCaptureNotificationId(item.tabId, item.id)));
    const lossNotices = collectPasswordCaptureQueueLossNotices(stored[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY],
      queue, [], session ? [session] : [], [], lockedQueue, lockedQueue);
    await chrome.storage.session.set({ [PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]: lossNotices,
      [PASSWORD_CAPTURE_QUEUE_KEY]: [], [PASSWORD_CAPTURE_SESSION_KEY]: null });
    await Promise.all([...notificationIds].map(id => chrome.notifications.clear(id).catch(() => undefined)));
  });
}

async function discardPasswordCaptureOrigin(origin) {
  passwordCaptureFailureNoticeMemory.discardOrigins([origin]);
  await navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    const stored = await chrome.storage.session.get([PASSWORD_CAPTURE_SESSION_KEY, PASSWORD_CAPTURE_QUEUE_KEY,
      PASSWORD_CAPTURE_LOCKED_QUEUE_KEY, PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY, PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]);
    const session = stored[PASSWORD_CAPTURE_SESSION_KEY];
    const queue = Array.isArray(stored[PASSWORD_CAPTURE_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_QUEUE_KEY] : [];
    const lockedQueue = Array.isArray(stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY] : [];
    const remaining = queue.filter(item => item?.origin !== origin);
    const remainingLocked = lockedQueue.filter(item => item?.origin !== origin);
    const failureNotices = Array.isArray(stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY])
      ? stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY] : [];
    const remainingFailureNotices = discardPasswordCaptureFailureNoticesForOrigins(failureNotices, [origin]);
    if (remaining.length === queue.length && remainingLocked.length === lockedQueue.length &&
      remainingFailureNotices.length === failureNotices.length) return;
    const lossNotices = collectPasswordCaptureQueueLossNotices(stored[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY],
      queue, remaining, session ? [session] : [], session ? [session] : [], lockedQueue, remainingLocked);
    await chrome.storage.session.set({ [PASSWORD_CAPTURE_QUEUE_KEY]: remaining,
      [PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]: remainingLocked,
      [PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]: lossNotices,
      [PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]: remainingFailureNotices });
  });
}

async function setPasswordCaptureOrigin(tabId, originValue, enabled) {
  const origin = exactHttpsOrigin(originValue);
  if (!origin || !Number.isSafeInteger(tabId) || tabId < 0) return { ok: false, error: "INVALID_SITE" };
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!passwordCaptureOriginStopTargetMatches(tab, tabId, origin)) return { ok: false, error: "TAB_CHANGED" };
  if (!enabled) {
    invalidatePendingPasswordCaptureFailureNoticeContextsForOrigin(origin);
    passwordCaptureFailureNoticeMemory.discardOrigins([origin]);
  }
  const pattern = `${origin}/*`;
  if (enabled && !(await chrome.permissions.contains({ origins: [pattern] }))) return { ok: false, error: "SITE_PERMISSION_REQUIRED" };
  if (!enabled) await syncPasswordCaptureConsent([origin], false);
  const mutation = await passwordCaptureOriginStore.update(current => enabled
    ? mergeGrantedPasswordCaptureOrigins(current, [pattern])
    : current.filter(item => item !== origin));
  if (!mutation.ok || (enabled && !mutation.origins.includes(origin))) return { ok: false, error: "TOO_MANY_SITES" };
  await refreshPasswordCaptureScripts();
  if (!enabled) {
    await discardPasswordCaptureOrigin(origin);
    await chrome.permissions.remove({ origins: [pattern] }).catch(() => false);
    await refreshPasswordCaptureScripts();
  }
  return { ok: true, enabled };
}

chrome.permissions.onRemoved.addListener(({ origins = [] }) => {
  const revoked = [...new Set(origins.map(value => {
    if (typeof value !== "string" || !value.endsWith("/*")) return "";
    return exactHttpsOrigin(value.slice(0, -2));
  }).filter(Boolean))];
  if (!revoked.length) return;
  for (const origin of revoked) invalidatePendingPasswordCaptureFailureNoticeContextsForOrigin(origin);
  void (async () => {
    const mutation = await passwordCaptureOriginStore.update(current => current.filter(origin => !revoked.includes(origin)));
    const affected = mutation.removed;
    if (!affected.length) return;
    await syncPasswordCaptureConsent(affected, false);
    for (const origin of affected) await discardPasswordCaptureOrigin(origin);
    await refreshPasswordCaptureScripts();
    await schedulePasswordCaptureExpiry();
  })().catch(() => undefined);
});

async function capturePasswordSubmission(request, sender) {
  const tabId = sender.tab?.id;
  let senderUrl;
  try { senderUrl = new URL(sender.url); } catch { return { ok: false, error: "INVALID_CAPTURE" }; }
  const origin = exactHttpsOrigin(senderUrl.origin);
  const capturedAt = Number(request.capturedAt);
  const now = Date.now();
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || (sender.documentLifecycle && sender.documentLifecycle !== "active") ||
    !Number.isSafeInteger(tabId) || typeof sender.documentId !== "string" || !sender.documentId ||
    sender.origin !== origin ||
    !origin || typeof request.username !== "string" || request.username.length > 512 ||
    typeof request.password !== "string" || request.password.length < 1 || request.password.length > 10_000 ||
    (request.passwordKind !== "current" && request.passwordKind !== "new") ||
    !Number.isFinite(capturedAt) || capturedAt > now + 2_000 || capturedAt < now - 60_000) return { ok: false, error: "INVALID_CAPTURE" };
  // A submission of the value Key Vault generated in this tab joins that candidate instead of adding a second one.
  const id = await generatedPasswordCaptureId(tabId, origin, request.password) ?? crypto.randomUUID();
  return queuePasswordCapture({ id, origin, tabId, documentId: sender.documentId, username: request.username,
    password: request.password, passwordKind: request.passwordKind, capturedAt });
}

/** Puts one candidate (a submitted or a generated password) in the capture queue; an existing `id` is replaced. */
async function queuePasswordCapture({ id, origin, tabId, documentId, username, password, passwordKind, capturedAt }) {
  const origins = await passwordCaptureOrigins();
  if (!origins.includes(origin) || !(await chrome.permissions.contains({ origins: [`${origin}/*`] }))) return { ok: false, error: "SITE_NOT_ALLOWED" };
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!activeTab || activeTab.id !== tabId) return { ok: false, error: "TAB_CHANGED" };
  const desktopRecord = await chrome.storage.session.get(SESSION_KEY);
  const desktopSession = desktopRecord[SESSION_KEY];
  if (desktopSession?.source === "desktop" && desktopSession.passwordCapture && desktopSession.expiresAt > Date.now()) {
    const expiresAt = Math.min(capturedAt + PASSWORD_CAPTURE_TTL_MS, desktopSession.expiresAt);
    const candidate = { id, origin, tabId, documentId, username, password, passwordKind,
      vaultBinding: "desktop", capturedAt, expiresAt };
    const capsule = await encryptPasswordCaptureEnvelope(candidate, desktopSession.passwordCapture.publicKey, desktopSession.passwordCapture.id);
    const result = await chrome.runtime.sendNativeMessage(NATIVE_FILL_HOST, {
      type: "vault.password_capture", capsule, expires_at_ms: expiresAt,
    }).catch(() => ({ status: "locked" }));
    return result?.status === "accepted" ? { ok: true, id } : { ok: false, error: result?.status === "timeout" ? "CAPTURE_EXPIRED" : "VAULT_LOCKED" };
  }
  await ensurePasswordCaptureBufferReady();
  const bindingRecord = await chrome.storage.local.get(PASSWORD_CAPTURE_VAULT_BINDING_KEY);
  const vaultBinding = bindingRecord[PASSWORD_CAPTURE_VAULT_BINDING_KEY];
  if (typeof vaultBinding !== "string" || !/^[A-Za-z0-9_-]{43}$/u.test(vaultBinding)) return { ok: false, error: "VAULT_NOT_BOUND" };
  const baseCandidate = {
    id, origin, tabId, documentId,
    username, password, passwordKind,
    vaultBinding, capturedAt, expiresAt: capturedAt + PASSWORD_CAPTURE_TTL_MS,
  };
  return navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    const latest = await chrome.storage.session.get([SESSION_KEY, PASSWORD_CAPTURE_SESSION_KEY,
      PASSWORD_CAPTURE_QUEUE_KEY, PASSWORD_CAPTURE_LOCKED_QUEUE_KEY, PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]);
    const checkedAt = Date.now();
    const latestVaultSession = latest[SESSION_KEY];
    const latestCaptureSession = latest[PASSWORD_CAPTURE_SESSION_KEY];
    const latestOrigins = await passwordCaptureOrigins();
    if (!latestOrigins.includes(origin) || !(await chrome.permissions.contains({ origins: [`${origin}/*`] }))) {
      return { ok: false, error: "SITE_NOT_ALLOWED" };
    }
    const currentTab = await chrome.tabs.get(tabId).catch(() => null);
    if (!currentTab || captureTabOrigin(currentTab.pendingUrl || currentTab.url) !== origin) return { ok: false, error: "TAB_CHANGED" };
    const queueBefore = Array.isArray(latest[PASSWORD_CAPTURE_QUEUE_KEY]) ? latest[PASSWORD_CAPTURE_QUEUE_KEY] : [];
    const lockedQueueBefore = Array.isArray(latest[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]) ? latest[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY] : [];
    if (!await restorePasswordCaptureOriginInvalidationMarkers([...queueBefore, ...lockedQueueBefore])) {
      return { ok: false, error: "CAPTURE_UNAVAILABLE" };
    }
    const currentQueue = queueBefore.filter(item => item && !passwordCaptureOriginInvalidationMemory.isInvalidated(item.id, checkedAt) &&
      Number.isFinite(item.expiresAt) && item.expiresAt > checkedAt);
    const lockedQueue = lockedQueueBefore.filter(item => item && !passwordCaptureOriginInvalidationMemory.isInvalidated(item.id, checkedAt) &&
      Number.isFinite(item.expiresAt) && item.expiresAt > checkedAt);
    const invalidatedQueueItems = [...queueBefore, ...lockedQueueBefore]
      .filter(item => passwordCaptureOriginInvalidationMemory.isInvalidated(item?.id, checkedAt));
    const existingIds = new Set([...currentQueue, ...lockedQueue].map(item => item.id).filter(id => typeof id === "string"));
    if (!existingIds.has(id) && existingIds.size >= PASSWORD_CAPTURE_QUEUE_LIMIT) return { ok: false, error: "CAPTURE_QUEUE_FULL" };
    const activeVault = Number.isFinite(latestVaultSession?.expiresAt) && latestVaultSession.expiresAt > checkedAt;
    const activeCapture = activeVault && latestCaptureSession?.vaultBinding === vaultBinding &&
      typeof latestCaptureSession?.id === "string" && typeof latestCaptureSession.publicKey === "string" &&
      Number.isFinite(latestCaptureSession.expiresAt) && latestCaptureSession.expiresAt > checkedAt && latestCaptureSession.expiresAt <= latestVaultSession.expiresAt;
    const candidate = {
      ...baseCandidate,
      expiresAt: activeCapture ? Math.min(baseCandidate.expiresAt, latestCaptureSession.expiresAt) : baseCandidate.expiresAt,
    };
    if (candidate.expiresAt <= checkedAt) return { ok: false, error: "CAPTURE_EXPIRED" };
    passwordCaptureBufferKey ??= await createPasswordCaptureBufferKey();
    const lockedEnvelope = await encryptLockedPasswordCapture(candidate, passwordCaptureBufferKey, checkedAt);
    const nextLockedQueue = activeCapture
      ? lockedQueue.filter(item => item.id !== id)
      : [...lockedQueue.filter(item => item.id !== id), lockedEnvelope];
    let nextQueue = currentQueue;
    if (activeCapture) {
      const envelope = await encryptPasswordCaptureEnvelope(candidate, latestCaptureSession.publicKey, latestCaptureSession.id);
      nextQueue = [...currentQueue.filter(item => item.sessionId === latestCaptureSession.id && item.id !== id), envelope];
    }
    const lossNotices = collectPasswordCaptureQueueLossNotices(latest[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY],
      queueBefore, nextQueue, latestCaptureSession ? [latestCaptureSession] : [],
      latestCaptureSession ? [latestCaptureSession] : [], lockedQueueBefore, nextLockedQueue);
    passwordCaptureOriginInvalidationMemory.track(candidate, checkedAt);
    await chrome.storage.session.set({
      [PASSWORD_CAPTURE_QUEUE_KEY]: nextQueue,
      [PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]: nextLockedQueue,
      [PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]: lossNotices,
    });
    await removePasswordCaptureOriginInvalidationMarkers(invalidatedQueueItems);
    return { ok: true, id };
  });
}

function passwordCaptureNotificationId(tabId, candidateId) {
  return `key-vault-password-capture-${tabId}-${candidateId}`;
}

async function hasPendingPasswordCaptureForTab(tabId, candidateId = null) {
  const stored = await chrome.storage.session.get([PASSWORD_CAPTURE_QUEUE_KEY, PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]);
  const queues = [stored[PASSWORD_CAPTURE_QUEUE_KEY], stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]];
  if (!await restorePasswordCaptureOriginInvalidationMarkers(queues.flatMap(queue => Array.isArray(queue) ? queue : []))) return false;
  return queues.some(queue =>
    Array.isArray(queue) && queue.some(item => !passwordCaptureOriginInvalidationMemory.isInvalidated(item?.id) &&
      item?.tabId === tabId && (candidateId === null || item.id === candidateId) &&
      Number.isFinite(item.expiresAt) && item.expiresAt > Date.now()));
}

async function pendingPasswordCaptureCount() {
  await ensurePasswordCaptureBufferReady();
  const stored = await chrome.storage.session.get([PASSWORD_CAPTURE_QUEUE_KEY, PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]);
  const now = Date.now();
  const queues = [stored[PASSWORD_CAPTURE_QUEUE_KEY], stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]];
  if (!await restorePasswordCaptureOriginInvalidationMarkers(queues.flatMap(queue => Array.isArray(queue) ? queue : []))) return 0;
  const ids = queues
    .flatMap(queue => Array.isArray(queue) ? queue : [])
    .filter(item => item && typeof item.id === "string" && !passwordCaptureOriginInvalidationMemory.isInvalidated(item.id, now) &&
      Number.isSafeInteger(item.tabId) && item.tabId >= 0 &&
      Number.isFinite(item.expiresAt) && item.expiresAt > now)
    .map(item => item.id);
  return new Set(ids).size;
}

async function announcePasswordCaptureFailure(tabId, result) {
  if (!Number.isSafeInteger(tabId) || tabId < 0) return false;
  const notice = globalThis.__keyVaultPasswordCaptureFeedback.failure(result, PASSWORD_CAPTURE_QUEUE_LIMIT);
  if (!notice) return false;
  const prefix = notice.kind === "vault-not-bound" ? PASSWORD_CAPTURE_CONNECT_NOTIFICATION_PREFIX
    : notice.kind === "capture-failed" ? PASSWORD_CAPTURE_FAILED_NOTIFICATION_PREFIX
      : PASSWORD_CAPTURE_LIMIT_NOTIFICATION_PREFIX;
  const notificationId = `${prefix}${tabId}`;
  const createdId = await chrome.notifications.create(notificationId, {
    type: "basic",
    iconUrl: "icons/icon128.png",
    title: t("鍵ハブ"),
    message: notice.message,
  });
  return createdId === notificationId;
}

async function isVaultLocked() {
  const stored = await chrome.storage.session.get(SESSION_KEY);
  const session = stored[SESSION_KEY];
  return !Number.isFinite(session?.expiresAt) || session.expiresAt <= Date.now();
}

async function schedulePasswordCaptureExpiry() {
  await ensurePasswordCaptureBufferReady();
  const stored = await chrome.storage.session.get([PASSWORD_CAPTURE_QUEUE_KEY, PASSWORD_CAPTURE_LOCKED_QUEUE_KEY,
    PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]);
  const now = Date.now();
  const nextExpiry = [stored[PASSWORD_CAPTURE_QUEUE_KEY], stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]]
    .flatMap(queue => Array.isArray(queue) ? queue : [])
    .concat(Array.isArray(stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]) ? stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY] : [])
    .filter(item => item && Number.isFinite(item.expiresAt) && item.expiresAt > now)
    .reduce((earliest, item) => Math.min(earliest, item.expiresAt), Infinity);
  if (!Number.isFinite(nextExpiry)) {
    await chrome.alarms.clear(PASSWORD_CAPTURE_EXPIRY_ALARM);
    return;
  }
  await chrome.alarms.create(PASSWORD_CAPTURE_EXPIRY_ALARM, { when: Math.max(nextExpiry, now + 30_000) });
}

async function clearExpiredPasswordCaptureFailureNotices() {
  passwordCaptureFailureNoticeMemory.clearExpired();
  await navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    const stored = await chrome.storage.session.get(PASSWORD_CAPTURE_FAILURE_NOTICES_KEY);
    const current = Array.isArray(stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY])
      ? stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY] : [];
    const next = prunePasswordCaptureFailureNotices(current);
    if (next.length !== current.length) {
      await chrome.storage.session.set({ [PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]: next });
    }
  });
}

function trackPasswordCaptureFailureNoticeContext(sender) {
  const context = createPasswordCaptureFailureNoticeContext(sender);
  if (!context) return null;
  const contexts = pendingPasswordCaptureFailureNoticeContexts.get(context.tabId) ?? new Set();
  contexts.add(context);
  pendingPasswordCaptureFailureNoticeContexts.set(context.tabId, contexts);
  return context;
}

function releasePasswordCaptureFailureNoticeContext(context) {
  if (!context) return;
  const contexts = pendingPasswordCaptureFailureNoticeContexts.get(context.tabId);
  contexts?.delete(context);
  if (!contexts?.size) pendingPasswordCaptureFailureNoticeContexts.delete(context.tabId);
}

function invalidatePendingPasswordCaptureFailureNoticeContexts(tabId, observedOrigin) {
  for (const context of pendingPasswordCaptureFailureNoticeContexts.get(tabId) ?? []) {
    invalidatePasswordCaptureFailureNoticeContext(context, tabId, observedOrigin);
  }
}

function invalidatePendingPasswordCaptureFailureNoticeContextsForOrigin(origin) {
  for (const [tabId, contexts] of pendingPasswordCaptureFailureNoticeContexts) {
    for (const context of contexts) {
      if (context.origin === origin) invalidatePasswordCaptureFailureNoticeContext(context, tabId, null);
    }
  }
}

async function removeStoredPasswordCaptureFailureNotice(noticeId) {
  try {
    const stored = await chrome.storage.session.get(PASSWORD_CAPTURE_FAILURE_NOTICES_KEY);
    const current = Array.isArray(stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY])
      ? stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY] : [];
    await chrome.storage.session.set({ [PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]: current.filter(item => item?.noticeId !== noticeId) });
  } catch { /* A failed session store has no durable notice to remove. */ }
}

async function storePasswordCaptureFailureNotice(result, sender, context) {
  if (!capturePasswordCaptureFailureNoticeContextIsCurrent(context, sender)) return false;
  const notice = createPasswordCaptureFailureNotice(result, sender, crypto.randomUUID());
  if (!notice) return false;
  const stored = await navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    const origins = await passwordCaptureOrigins();
    if (!origins.includes(notice.origin) || !(await chrome.permissions.contains({ origins: [`${notice.origin}/*`] }))) return false;
    const currentTab = await chrome.tabs.get(notice.tabId).catch(() => null);
    if (!capturePasswordCaptureFailureNoticeContextIsCurrent(context, sender) ||
      captureTabOrigin(currentTab?.pendingUrl || currentTab?.url) !== notice.origin) return false;
    passwordCaptureFailureNoticeMemory.queue(notice);
    passwordCaptureOriginInvalidationMemory.track(notice);
    try {
      const current = await chrome.storage.session.get(PASSWORD_CAPTURE_FAILURE_NOTICES_KEY);
      const next = queuePasswordCaptureFailureNotice(current[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY], notice);
      if (!capturePasswordCaptureFailureNoticeContextIsCurrent(context, sender)) {
        passwordCaptureFailureNoticeMemory.remove(notice.noticeId);
        return false;
      }
      await chrome.storage.session.set({ [PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]: next });
    } catch { /* The bounded worker-memory copy remains available if session storage fails. */ }
    if (!capturePasswordCaptureFailureNoticeContextIsCurrent(context, sender)) {
      passwordCaptureFailureNoticeMemory.remove(notice.noticeId);
      await removeStoredPasswordCaptureFailureNotice(notice.noticeId);
      return false;
    }
    return true;
  });
  if (!stored) return false;
  await schedulePasswordCaptureExpiry().catch(() => undefined);
  return notice.noticeId;
}

async function markPasswordCaptureFailureNoticeReadyForSender(noticeId, sender, context) {
  const origin = exactHttpsOrigin(sender.origin);
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 ||
    (sender.documentLifecycle && sender.documentLifecycle !== "active") || !origin ||
    !Number.isSafeInteger(sender.tab?.id) || typeof sender.documentId !== "string" ||
    !capturePasswordCaptureFailureNoticeContextIsCurrent(context, sender)) return false;
  return navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    const origins = await passwordCaptureOrigins();
    if (!origins.includes(origin) || !(await chrome.permissions.contains({ origins: [`${origin}/*`] }))) return false;
    const currentTab = await chrome.tabs.get(sender.tab.id).catch(() => null);
    if (captureTabOrigin(currentTab?.pendingUrl || currentTab?.url) !== origin ||
      !capturePasswordCaptureFailureNoticeContextIsCurrent(context, sender)) return false;
    const memoryReady = passwordCaptureFailureNoticeMemory.markReady(sender, noticeId);
    try {
      const stored = await chrome.storage.session.get(PASSWORD_CAPTURE_FAILURE_NOTICES_KEY);
      const current = Array.isArray(stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY])
        ? stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY] : [];
      const result = markPasswordCaptureFailureNoticeReady(current, sender, noticeId);
      if (result.marked) {
        await chrome.storage.session.set({ [PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]: result.notices });
        if (!capturePasswordCaptureFailureNoticeContextIsCurrent(context, sender)) {
          passwordCaptureFailureNoticeMemory.remove(noticeId);
          await removeStoredPasswordCaptureFailureNotice(noticeId);
          return false;
        }
        return true;
      }
    } catch { /* The short-lived worker-memory notice is the fallback when session storage fails. */ }
    if (!capturePasswordCaptureFailureNoticeContextIsCurrent(context, sender)) return false;
    return memoryReady || passwordCaptureFailureNoticeMemory.markReady(sender, noticeId);
  });
}

async function removePasswordCaptureFailureNoticeById(noticeId) {
  if (typeof noticeId !== "string") return false;
  const memoryRemoved = passwordCaptureFailureNoticeMemory.remove(noticeId);
  return navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    try {
      const stored = await chrome.storage.session.get(PASSWORD_CAPTURE_FAILURE_NOTICES_KEY);
      const current = Array.isArray(stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY])
        ? stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY] : [];
      const notice = current.find(item => item?.noticeId === noticeId);
      if (!notice) return memoryRemoved;
      const result = removePasswordCaptureFailureNotice(current, notice.tabId, notice.origin, noticeId);
      if (!result.removed) return memoryRemoved;
      await chrome.storage.session.set({ [PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]: result.notices });
      return true;
    } catch { return memoryRemoved; }
  });
}

async function announceReadyPasswordCaptureFailureNotice(noticeId, sender, context) {
  if (!await markPasswordCaptureFailureNoticeReadyForSender(noticeId, sender, context)) return false;
  await chrome.tabs.sendMessage(sender.tab.id, { type: "KV_PASSWORD_CAPTURE_FAILURE_NOTICE_AVAILABLE" }, { documentId: sender.documentId }).catch(() => undefined);
  return true;
}

async function readPasswordCaptureFailureNoticeForSender(sender) {
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 ||
    (sender.documentLifecycle && sender.documentLifecycle !== "active") ||
    !Number.isSafeInteger(sender.tab?.id) || typeof sender.documentId !== "string") return { ok: false };
  const origin = exactHttpsOrigin(sender.origin);
  let senderUrl;
  try { senderUrl = new URL(sender.url); } catch { return { ok: false }; }
  if (!origin || senderUrl.origin !== origin || senderUrl.protocol !== "https:") return { ok: false };
  const origins = await passwordCaptureOrigins();
  if (!origins.includes(origin) || !(await chrome.permissions.contains({ origins: [`${origin}/*`] }))) return { ok: false };
  return navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    let result;
    try {
      const currentTab = await chrome.tabs.get(sender.tab.id).catch(() => null);
      if (captureTabOrigin(currentTab?.pendingUrl || currentTab?.url) !== origin) {
        return { ok: true, noticeId: null, message: null };
      }
      const stored = await chrome.storage.session.get(PASSWORD_CAPTURE_FAILURE_NOTICES_KEY);
      const current = Array.isArray(stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY])
        ? stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY] : [];
      if (!await restorePasswordCaptureOriginInvalidationMarkers(current)) {
        const memoryResult = passwordCaptureFailureNoticeMemory.read(sender);
        result = readPasswordCaptureFailureNotice(memoryResult.notices.filter(item =>
          !passwordCaptureOriginInvalidationMemory.isInvalidated(item?.noticeId)), sender);
      } else {
        const eligible = current.filter(item => !passwordCaptureOriginInvalidationMemory.isInvalidated(item?.noticeId));
        const memoryResult = passwordCaptureFailureNoticeMemory.read(sender);
        const liveMemoryNotices = memoryResult.notices.filter(item =>
          !passwordCaptureOriginInvalidationMemory.isInvalidated(item?.noticeId));
        result = readPasswordCaptureFailureNotice([...eligible, ...liveMemoryNotices], sender);
        const pruned = prunePasswordCaptureFailureNotices(current);
        const retained = pruned.filter(item => !passwordCaptureOriginInvalidationMemory.isInvalidated(item.noticeId));
        if (retained.length !== current.length) {
          await chrome.storage.session.set({ [PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]: retained });
          await removePasswordCaptureOriginInvalidationMarkers(current.filter(item =>
            passwordCaptureOriginInvalidationMemory.isInvalidated(item?.noticeId)));
        }
      }
    } catch {
      const memoryResult = passwordCaptureFailureNoticeMemory.read(sender);
      result = readPasswordCaptureFailureNotice(memoryResult.notices.filter(item =>
        !passwordCaptureOriginInvalidationMemory.isInvalidated(item?.noticeId)), sender);
    }
    const feedback = result.notice ? globalThis.__keyVaultPasswordCaptureFeedback.failure(result.notice) : null;
    return { ok: true, noticeId: result.notice?.noticeId ?? null, message: feedback?.message ?? null };
  });
}

async function acknowledgePasswordCaptureFailureNoticeForSender(request, sender) {
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 ||
    (sender.documentLifecycle && sender.documentLifecycle !== "active") ||
    !Number.isSafeInteger(sender.tab?.id) || typeof sender.documentId !== "string") return { ok: false };
  const origin = exactHttpsOrigin(sender.origin);
  let senderUrl;
  try { senderUrl = new URL(sender.url); } catch { return { ok: false }; }
  if (!origin || senderUrl.origin !== origin || senderUrl.protocol !== "https:") return { ok: false };
  const origins = await passwordCaptureOrigins();
  if (!origins.includes(origin) || !(await chrome.permissions.contains({ origins: [`${origin}/*`] }))) return { ok: false };
  return navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    const memoryNotice = passwordCaptureFailureNoticeMemory.get(request.noticeId);
    const memoryCanAcknowledge = passwordCaptureFailureNoticeMemory.canAcknowledge(sender, request.noticeId);
    try {
      const stored = await chrome.storage.session.get(PASSWORD_CAPTURE_FAILURE_NOTICES_KEY);
      const current = Array.isArray(stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY])
        ? stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY] : [];
      const sessionResult = acknowledgePasswordCaptureFailureNotice(current, sender, request.noticeId);
      if (!sessionResult.acknowledged && !memoryCanAcknowledge) return { ok: true, acknowledged: false };
      const target = memoryNotice ?? current.find(item => item?.noticeId === request.noticeId);
      const withoutOlderNotices = target
        ? discardPasswordCaptureFailureNoticesBefore(sessionResult.notices, sender.tab.id, origin,
          Number.isFinite(target.createdAt) ? target.createdAt : target.expiresAt - 5 * 60 * 1000,
          request.noticeId, Number.isSafeInteger(target.sequence) ? target.sequence : 0)
        : sessionResult.notices;
      if (withoutOlderNotices.length !== current.length || withoutOlderNotices.some((item, index) => item !== current[index])) {
        await chrome.storage.session.set({ [PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]: withoutOlderNotices });
      }
      const memoryAcknowledged = passwordCaptureFailureNoticeMemory.acknowledge(sender, request.noticeId);
      return { ok: true, acknowledged: sessionResult.acknowledged || memoryAcknowledged };
    } catch {
      return { ok: true, acknowledged: false };
    }
  });
}

async function clearPasswordCaptureNotification(tabId, candidateId) {
  await chrome.notifications.clear(passwordCaptureNotificationId(tabId, candidateId)).catch(() => undefined);
}

async function clearPasswordCaptureLimitNotificationsIfAvailable() {
  if (await pendingPasswordCaptureCount() >= PASSWORD_CAPTURE_QUEUE_LIMIT) return;
  const notifications = await chrome.notifications.getAll().catch(() => ({}));
  await Promise.all(Object.keys(notifications)
    .filter(id => id.startsWith(PASSWORD_CAPTURE_LIMIT_NOTIFICATION_PREFIX))
    .map(id => chrome.notifications.clear(id).catch(() => undefined)));
}

async function clearStalePasswordCaptureNotifications() {
  const notifications = await chrome.notifications.getAll().catch(() => ({}));
  const notices = Object.keys(notifications).flatMap(id => {
    const match = /^key-vault-password-capture-(\d+)-([A-Za-z0-9-]{1,128})$/u.exec(id);
    return match ? [{ id, tabId: Number(match[1]), candidateId: match[2] }] : [];
  });
  for (const notice of notices) {
    await navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
      if (!await hasPendingPasswordCaptureForTab(notice.tabId, notice.candidateId)) {
        await chrome.notifications.clear(notice.id).catch(() => undefined);
      }
    });
  }
  await clearPasswordCaptureLimitNotificationsIfAvailable();
}

async function openPasswordCaptureVault() {
  const origin = normalizeAppOrigin((await getSettings()).appOrigin);
  if (!origin) {
    await chrome.runtime.openOptionsPage();
    return false;
  }
  const storedOwner = await chrome.storage.session.get(PASSWORD_CAPTURE_LAST_OWNER_KEY);
  const owner = storedOwner[PASSWORD_CAPTURE_LAST_OWNER_KEY];
  const existing = owner?.ownerOrigin === origin && Number.isSafeInteger(owner.ownerTabId)
    ? await chrome.tabs.get(owner.ownerTabId).catch(() => null) : null;
  // Without a host permission for the vault origin, Chrome hides the tab URL. The owner record itself is
  // proof enough then: tabs.onUpdated ("loading", sent with or without the URL) and tabs.onRemoved remove it
  // as soon as that tab starts another document or closes, so a live record means the owner page is still there.
  const urlVisible = [existing?.url, existing?.pendingUrl].some(value => typeof value === "string" && value.length > 0);
  if (existing && (urlVisible ? isPasswordCaptureVaultTab(existing, origin) : true)) {
    await chrome.tabs.update(existing.id, { active: true });
    if (Number.isSafeInteger(existing.windowId)) await chrome.windows.update(existing.windowId, { focused: true }).catch(() => undefined);
  } else await chrome.tabs.create({ url: origin });
  return true;
}

async function announcePasswordCaptureCandidate(tabId, candidateId, pageUi = null) {
  if (pageUi) {
    await chrome.scripting.executeScript({ target: { tabId, documentIds: [pageUi.documentId] }, files: ["inline-menu-host.js"] })
      .catch(() => undefined);
    const deadline = Date.now() + 800;
    let shown = null;
    do {
      shown = await chrome.tabs.sendMessage(tabId, { type: "KV_PAGE_UI_CAPTURE", token: pageUi.token },
        { documentId: pageUi.documentId }).catch(() => null);
      if (shown?.ok === true || Date.now() >= deadline) break;
      await sleep(50);
    } while (await topPageUiContext(pageUi.token));
    if (shown?.ok === true) return;
    pageUiContexts.delete(pageUi.token);
  }
  const canOpenPopup = await navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    if (!await hasPendingPasswordCaptureForTab(tabId, candidateId)) return;
    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return activeTab?.id === tabId;
  });
  if (canOpenPopup) {
    try {
      await chrome.action.openPopup();
      return;
    } catch { /* Older browser versions may not open an action popup from the worker. */ }
  }
  await navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    if (!await hasPendingPasswordCaptureForTab(tabId, candidateId)) return;
    const notificationId = passwordCaptureNotificationId(tabId, candidateId);
    await chrome.notifications.create(notificationId, {
      type: "basic",
      iconUrl: "icons/icon128.png",
      title: t("鍵ハブ"),
      message: t("ログイン情報の保存候補があります。鍵ハブを開いて確認してください。"),
      priority: 1,
    });
    if (!await hasPendingPasswordCaptureForTab(tabId, candidateId)) {
      await chrome.notifications.clear(notificationId).catch(() => undefined);
    }
  }).catch(() => undefined);
}

// Candidate score: the best entry URL score, or a flat IdP-origin score when the page is one
// of the entry's declared identity-provider origins (OAuth / multi-stage login).
function credentialScore(credential, pageUrl) {
  if (credential.browserFill?.mode === "exactHost") {
    try {
      const page = new URL(pageUrl);
      if (!classifyAutofillUrl(pageUrl).allowed) return 0;
      return credential.urls.some((value) => {
        try {
          return classifyAutofillUrl(value).allowed && new URL(value).origin === page.origin;
        } catch {
          return false;
        }
      }) ? 80 : 0;
    } catch {
      return 0;
    }
  }
  let score = Math.max(...credential.urls.map((url) => scoreUrl(pageUrl, url)));
  try {
    const page = new URL(pageUrl);
    if (page.protocol === "https:" && credential.idpOrigins.includes(page.origin)) score = Math.max(score, IDP_ORIGIN_SCORE);
  } catch { /* unparsable page URL never matches */ }
  // Equivalent domains (apple.com <-> icloud.com): below a same-host and an IdP-origin match.
  if (score === 0 && classifyAutofillUrl(pageUrl).allowed) score = equivalentSiteScore(credential, pageUrl);
  return score;
}

function scoreUrl(pageUrl, credentialUrl) {
  try {
    const page = new URL(pageUrl);
    const candidate = new URL(credentialUrl);
    if (!classifyAutofillUrl(pageUrl).allowed || !classifyAutofillUrl(credentialUrl).allowed) return 0;
    if (page.protocol !== candidate.protocol || page.hostname !== candidate.hostname) return 0;
    const pagePort = page.port || (page.protocol === "https:" ? "443" : "80");
    const candidatePort = candidate.port || (candidate.protocol === "https:" ? "443" : "80");
    if (pagePort !== candidatePort) return 0;
    if (page.origin === candidate.origin && page.pathname === candidate.pathname) return 100;
    if (page.pathname.startsWith(candidate.pathname.endsWith("/") ? candidate.pathname : `${candidate.pathname}/`)) return 90;
    return 80;
  } catch {
    return 0;
  }
}

function matchingCredentials(session, pageUrl) {
  return partitionSignInWithMatches(session.credentials
    .map((credential) => ({ credential, score: credentialScore(credential, pageUrl) }))
    .filter(({ score }) => score > 0)
    .sort((a, b) => b.score - a.score || a.credential.path.localeCompare(b.credential.path))).autofill;
}

function matchingSignInWithCredentials(session, pageUrl) {
  return partitionSignInWithMatches(session.credentials
    .map((credential) => ({ credential, score: credentialScore(credential, pageUrl) }))
    .filter(({ score }) => score > 0)
    .sort((a, b) => b.score - a.score || a.credential.path.localeCompare(b.credential.path))).signInWith;
}

function matchingAutoTypeCredentials(session, pageUrl) {
  const matched = new Map(matchingCredentials(session, pageUrl).map((item) => [item.credential.id, item]));
  for (const credential of session.credentials) {
    const scopeMatches = credential.autoTypeRules.filter((rule) => rule.enabled && autoTypeRuleMatchesUrl(rule, pageUrl));
    if (scopeMatches.length > 0 && !matched.has(credential.id)) matched.set(credential.id, { credential, score: 110 });
  }
  return [...matched.values()].sort((a, b) => b.score - a.score || a.credential.path.localeCompare(b.credential.path));
}

async function openAutoTypeChooser(tabId, reason, fallback = null) {
  await chrome.storage.session.set({ [AUTO_TYPE_NOTICE_KEY]: { tabId, reason, fallback, expiresAt: Date.now() + 30_000 } });
  try { await chrome.action.openPopup(); }
  catch {
    await chrome.action.setBadgeText({ text: "?", tabId });
    await chrome.action.setTitle({ title: t("鍵ハブ: 候補を選択してください"), tabId });
  }
}

function macroFallback(reason, available = false) {
  return { ok: false, error: "AUTO_TYPE_RULE_REQUIRED", fallback: { kind: "saved-declarative-macro", available, reason, secretValuesIncluded: false } };
}

// ---- Multi-stage Auto-Type ({ENTER}/{NEXT} stages, TOTP, IdP origins) ----
// Secrets never leave this worker except as the value of one confirmed page field.

function sleep(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

// The top document of the active tab, limited to the execution's own tab or a window tracked for it.
async function observeExecutionDocument(state) {
  const [active] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (!active?.id || typeof active.windowId !== "number") return null;
  if (active.id !== state.tabId && !state.windowIds.includes(active.windowId)) return null;
  const captured = await captureTopDocument(active.id).catch(() => null);
  return captured ? { tabId: active.id, windowId: active.windowId, documentId: captured.documentId, url: captured.url } : null;
}

// The TOTP insert step of a stage, only when it is the last insert (no {TAB} after it), i.e. the field still holding focus.
function lastInsertStepIfTotp(steps) {
  const inserts = steps.filter((step) => step.type === "insert");
  const last = inserts[inserts.length - 1];
  if (!last || last.purpose !== "totp") return null;
  const lastIndex = steps.lastIndexOf(last);
  return steps.slice(lastIndex + 1).some((step) => step.type === "tab") ? null : last;
}

async function stageValue(credential, purpose, label) {
  if (purpose === "extra") {
    // {S:label}: only fields the person marked for filling into sites are in the session (extraFields).
    const named = (credential.extraFields ?? []).filter((field) => field.label === label);
    if (named.length !== 1) throw new Error("EXTRA_FIELD_NOT_FOUND");
    return named[0].value;
  }
  if (purpose === "totp") {
    if (!credential.totp) throw new Error("TOTP_NOT_CONFIGURED");
    return (await generateTotpCode(credential.totp)).code;
  }
  return credential[purpose];
}

async function finishExecution(state, reason) {
  await deleteExecution(state.executionId);
  await chrome.storage.session.remove(AUTO_TYPE_SUBMIT_KEY);
  const send = (message) => chrome.tabs.sendMessage(state.tabId, message, { documentId: state.documentId }).catch(() => undefined);
  await send({ type: "KV_AUTO_TYPE_MACRO_ABORT", executionId: state.executionId });
  const submitted = state.phase === "done" && state.stages.flat().some((step) => step.type === "submit");
  return reason === "DONE" ? { ok: true, strategy: "saved-declarative-macro", submitted } : { ok: false, error: reason };
}

// Runs the insert/tab/wait steps of the current stage in the document recorded on `state`.
async function runStageInputs(state, credential) {
  const send = (message) => chrome.tabs.sendMessage(state.tabId, message, { documentId: state.documentId });
  try {
    await chrome.scripting.executeScript({ target: { tabId: state.tabId, frameIds: [0] }, files: ["content.js"] });
  } catch {
    return { ok: false, error: "PERMISSION_REQUIRED" };
  }
  const observed = await observeExecutionDocument(state);
  if (!observed || observed.tabId !== state.tabId || observed.documentId !== state.documentId || observed.url !== state.url) return { ok: false, error: "TAB_CHANGED" };
  const steps = stageInputSteps(state);
  const prepared = await send({ type: "KV_AUTO_TYPE_MACRO_PREPARE", executionId: state.executionId, firstPurpose: firstInsertPurpose(steps) }).catch(() => null);
  if (!prepared?.ok) return { ok: false, error: prepared?.error ?? "FORM_NOT_FOUND" };
  const finalStage = !stageSubmitStep(state);
  for (let index = 0; index < steps.length; index += 1) {
    const step = steps[index];
    if (Date.now() >= state.deadline) return { ok: false, error: "EXPIRED" };
    if (step.type === "wait") { await sleep(step.milliseconds); continue; }
    const again = await observeExecutionDocument(state);
    if (!again || again.documentId !== state.documentId || again.url !== state.url) return { ok: false, error: "TAB_CHANGED" };
    let value;
    try { value = step.type === "insert" ? await stageValue(credential, step.purpose, step.label) : undefined; }
    catch (error) { return { ok: false, error: error?.message === "EXTRA_FIELD_NOT_FOUND" ? "EXTRA_FIELD_NOT_FOUND" : "TOTP_NOT_CONFIGURED" }; }
    const result = await send({ type: "KV_AUTO_TYPE_MACRO_STEP", executionId: state.executionId, step, ...(value === undefined ? {} : { value }), final: finalStage && index === steps.length - 1 }).catch(() => null);
    if (!result?.ok) return { ok: false, error: result?.error ?? "MACRO_FAILED" };
  }
  return { ok: true };
}

async function publishSubmitConfirmation(state, credential) {
  await chrome.storage.session.set({ [AUTO_TYPE_SUBMIT_KEY]: {
    executionId: state.executionId, tabId: state.tabId, ...state.awaiting, title: credential.title, path: credential.path, usernameHint: usernameHint(credential.username),
  } });
  try { await chrome.action.openPopup(); }
  catch {
    await chrome.action.setBadgeText({ text: "!", tabId: state.tabId });
    await chrome.action.setTitle({ title: t("鍵ハブ: {stageNumber}段目の送信を確認してください", { stageNumber: state.awaiting.stageNumber }), tabId: state.tabId });
  }
}

// A call into a document that is being replaced may never settle: right after a confirmed submit the tab can
// still show the old document, and a message sent to it while the navigation commits is neither answered nor
// rejected. Each call in the transition wait is therefore bounded, and an unanswered one counts as "not ready".
const TRANSITION_CALL_TIMEOUT_MS = 2000;

function settleWithin(promise, timeoutMs) {
  let timer;
  const expired = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("TRANSITION_TIMEOUT")), timeoutMs); });
  return Promise.race([promise, expired]).finally(() => clearTimeout(timer));
}

// Waits (bounded) for the next stage's first field to be reachable in an approved document.
async function awaitTransition(state) {
  const purpose = firstInsertPurpose(stageInputSteps({ ...state, stageIndex: state.stageIndex + 1 }));
  let lastError = "TRANSITION_TIMEOUT";
  while (Date.now() < state.transitionDeadline) {
    const observed = await settleWithin(observeExecutionDocument(state), TRANSITION_CALL_TIMEOUT_MS).catch(() => null);
    if (observed) {
      const accepted = acceptObservedDocument(state, observed);
      if (!accepted.ok && accepted.state) return { ok: false, error: accepted.error, state: accepted.state };
      if (accepted.ok) {
        let probe = null;
        try {
          await settleWithin(chrome.scripting.executeScript({ target: { tabId: observed.tabId, frameIds: [0] }, files: ["content.js"] }), TRANSITION_CALL_TIMEOUT_MS);
          probe = await settleWithin(chrome.tabs.sendMessage(observed.tabId, { type: "KV_AUTO_TYPE_MACRO_PREPARE", executionId: state.executionId, firstPurpose: purpose }, { documentId: observed.documentId }), TRANSITION_CALL_TIMEOUT_MS);
        } catch (error) {
          // A window opened by the confirmed submit has no activeTab grant yet: the user presses the hotkey there to resume.
          if (String(error?.message ?? error).includes("Cannot access") || String(error?.message ?? error).includes("permission")) return { ok: false, error: "PERMISSION_REQUIRED", state };
        }
        if (probe?.ok) return { ok: true, state: accepted.state };
        lastError = probe?.error ?? "FORM_NOT_FOUND";
      } else lastError = accepted.error;
    }
    await sleep(250);
  }
  return { ok: false, error: lastError === "TRANSITION_TIMEOUT" ? "TRANSITION_TIMEOUT" : lastError, state: abortExecution(state, "EXPIRED") };
}

// Drives one execution until it needs a human click (confirm), a hotkey resume (permission), or finishes.
async function continueExecution(executionId, credential) {
  let state = await getExecution(executionId);
  if (!state) return { ok: false, error: "EXPIRED" };
  for (;;) {
    if (Date.now() >= state.deadline) return finishExecution(await setExecution(abortExecution(state, "EXPIRED")), "EXPIRED");
    if (state.phase === "stage") {
      const typed = await runStageInputs(state, credential);
      if (!typed.ok) {
        if (typed.error === "PERMISSION_REQUIRED") { await setExecution(state); return { ok: false, error: "PERMISSION_REQUIRED", resumable: true }; }
        return finishExecution(await setExecution(abortExecution(state, typed.error)), typed.error);
      }
      if (!stageSubmitStep(state)) {
        const done = completeWithoutSubmit(state);
        return finishExecution(await setExecution(done.state), "DONE");
      }
      const observed = await observeExecutionDocument(state);
      const confirm = requestSubmitConfirmation(state, observed ?? { documentId: null, url: null });
      if (!confirm.ok) return finishExecution(await setExecution(confirm.state ?? abortExecution(state, confirm.error)), confirm.error);
      state = await setExecution(confirm.state);
      await publishSubmitConfirmation(state, credential);
      return { ok: true, awaiting: state.awaiting };
    }
    if (state.phase === "transition") {
      const moved = await awaitTransition(state);
      if (!moved.ok) {
        if (moved.error === "PERMISSION_REQUIRED") { await setExecution(moved.state); return { ok: false, error: "PERMISSION_REQUIRED", resumable: true }; }
        return finishExecution(await setExecution(moved.state), moved.error);
      }
      state = await setExecution(moved.state);
      continue;
    }
    if (state.phase === "done") return finishExecution(state, "DONE");
    return finishExecution(state, state.abortReason ?? "ABORTED");
  }
}

async function executeSavedAutoTypeRule(tabId, captured, credential, rule) {
  // {S:label} names a field before anything is typed: a missing one refuses the whole rule instead of stopping half-way.
  for (const step of rule.steps) {
    if (step.purpose === "extra" && (credential.extraFields ?? []).filter((field) => field.label === step.label).length !== 1) return macroFallback("EXTRA_FIELD_NOT_FOUND", true);
  }
  for (const existing of Object.values(await allExecutions())) await finishExecution(existing, "SUPERSEDED");
  const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (active?.id !== tabId || typeof active.windowId !== "number") return { ok: false, error: "TAB_CHANGED" };
  let state;
  try {
    state = await setExecution(createAutoTypeExecution({
      executionId: crypto.randomUUID(), credentialId: credential.id, ruleId: rule.id, steps: rule.steps,
      tabId, windowId: active.windowId, documentId: captured.documentId, url: captured.url, idpOrigins: credential.idpOrigins,
    }));
  } catch { return macroFallback("STAGE_LIMIT"); }
  const result = await continueExecution(state.executionId, credential);
  if (result.ok) await recordFillUse(credential.id);
  if (result.ok) return result.awaiting ? { ok: true, strategy: "saved-declarative-macro", submitted: false, awaitingConfirmation: result.awaiting } : result;
  if (result.error === "TAB_CHANGED" || result.error === "EXPIRED") return result;
  return macroFallback(result.error, true);
}

// Popup send / cancel for the stage that is waiting. Only here does a submit step reach the page.
async function confirmAutoTypeSubmit(executionId, approved) {
  const session = await getLiveSession();
  const state = await getExecution(String(executionId));
  if (!session || !state) { await chrome.storage.session.remove(AUTO_TYPE_SUBMIT_KEY); return { ok: false, error: "EXPIRED" }; }
  const credential = session.credentials.find((item) => item.id === state.credentialId);
  const resolved = resolveSubmitConfirmation(state, state.executionId, approved === true);
  await chrome.storage.session.remove(AUTO_TYPE_SUBMIT_KEY);
  if (!resolved.ok || !credential) return finishExecution(await setExecution(resolved.state ?? abortExecution(state, resolved.error)), resolved.error ?? "LOCKED");
  const submitting = await setExecution(resolved.state);
  const observed = await observeExecutionDocument(submitting);
  if (!observed || observed.tabId !== submitting.tabId || observed.documentId !== submitting.documentId || observed.url !== submitting.url) {
    return finishExecution(await setExecution(abortExecution(submitting, "TAB_CHANGED")), "TAB_CHANGED");
  }
  let result;
  try {
    // {TOTP} typed before the human confirmed may have rolled over while the popup waited: regenerate right before the submit
    // when the focused field is still the TOTP field (the last insert of this stage), so the page receives a fresh code.
    const refresh = lastInsertStepIfTotp(stageInputSteps(submitting));
    if (refresh) {
      let code;
      try { code = await stageValue(credential, "totp"); }
      catch { return finishExecution(await setExecution(abortExecution(submitting, "TOTP_NOT_CONFIGURED")), "TOTP_NOT_CONFIGURED"); }
      const refreshed = await chrome.tabs.sendMessage(submitting.tabId, { type: "KV_AUTO_TYPE_MACRO_STEP", executionId: submitting.executionId, step: refresh, value: code, final: false }, { documentId: submitting.documentId });
      if (!refreshed?.ok) return finishExecution(await setExecution(abortExecution(submitting, refreshed?.error ?? "MACRO_FAILED")), refreshed?.error ?? "MACRO_FAILED");
    }
    result = await chrome.tabs.sendMessage(submitting.tabId, { type: "KV_AUTO_TYPE_MACRO_STEP", executionId: submitting.executionId, step: resolved.submit, confirmed: true, final: true }, { documentId: submitting.documentId });
  } catch { result = null; }
  if (!result?.ok) return finishExecution(await setExecution(abortExecution(submitting, result?.error ?? "SUBMIT_FAILED")), result?.error ?? "SUBMIT_FAILED");
  const transition = beginTransition(submitting);
  await setExecution(transition.state);
  return continueExecution(submitting.executionId, credential);
}

async function pendingSubmitConfirmation(tabId) {
  const stored = await chrome.storage.session.get(AUTO_TYPE_SUBMIT_KEY);
  const pending = stored[AUTO_TYPE_SUBMIT_KEY];
  if (!pending || pending.expiresAt <= Date.now() || !(await getExecution(pending.executionId))) { await chrome.storage.session.remove(AUTO_TYPE_SUBMIT_KEY); return null; }
  // The card only *displays* the pending stage; the actual submit re-verifies the tab, document, and origin
  // in confirmAutoTypeSubmit, so showing it regardless of which tab opened the popup leaks nothing extra.
  return { ...pending, forThisTab: !Number.isFinite(tabId) || pending.tabId === tabId };
}

// Alt+Shift+K inside a window opened by a confirmed stage resumes the execution (grants activeTab there).
async function resumeExecutionFromHotkey(session, tab) {
  for (const state of Object.values(await allExecutions())) {
    if (!["stage", "transition"].includes(state.phase)) continue;
    if (tab.id !== state.tabId && !state.windowIds.includes(tab.windowId)) continue;
    const credential = session.credentials.find((item) => item.id === state.credentialId);
    if (!credential) continue;
    return continueExecution(state.executionId, credential);
  }
  return null;
}

chrome.windows.onCreated.addListener((window) => {
  void (async () => {
    for (const state of Object.values(await allExecutions())) {
      const tracked = trackWindow(state, window.id);
      if (tracked !== state) await setExecution(tracked);
    }
  })().catch(() => undefined);
});

// ---- Recording mode: capture the structure of a login the human performs and propose an Auto-Type rule ----
// One recording at a time, in chrome.storage.session. Events arrive from content.js (structure only: field kind,
// order, Tab/Enter/submit) and from this worker (document transitions). auto-type-record.js builds the DSL.
const RECORDING_KEY = "autoTypeRecording";
const RECORD_SUGGESTION_KEY = "autoTypeRecordSuggestion";
const MACRO_PROPOSALS_KEY = "macroProposals";
const MAX_MACRO_PROPOSALS = 20;
const MACRO_QUEUE_LOCK = "key-vault-macro-proposals";
const RECORD_EVENT_KINDS = new Set(["focus", "input", "tab", "enter", "submit"]);
const FIELD_DESCRIPTOR_KEYS = ["type", "autocomplete", "name", "id", "label", "placeholder", "inputmode"];
let recordingQueue = Promise.resolve();
let recordingWatcher = null;

async function getRecording() {
  const stored = await chrome.storage.session.get(RECORDING_KEY);
  return stored[RECORDING_KEY] && typeof stored[RECORDING_KEY] === "object" ? stored[RECORDING_KEY] : null;
}

// Every mutation of the recording goes through one queue so page events and the document watcher never clobber each other.
function mutateRecording(update) {
  const operation = recordingQueue.then(async () => {
    const current = await getRecording();
    const next = await update(current);
    if (next === undefined) return current;
    if (next === null) await chrome.storage.session.remove(RECORDING_KEY);
    else await chrome.storage.session.set({ [RECORDING_KEY]: next });
    return next;
  });
  recordingQueue = operation.then(() => undefined, () => undefined);
  return operation;
}

function sendToRecordingDocument(state, message) {
  return chrome.tabs.sendMessage(state.tabId, message, { documentId: state.documentId }).catch(() => null);
}

async function setRecordBadge(tabId, text, title) {
  await chrome.action.setBadgeText({ text, tabId }).catch(() => undefined);
  await chrome.action.setTitle({ title, tabId }).catch(() => undefined);
}

function describeRecording(state) {
  return {
    recordId: state.recordId, phase: state.phase, tabId: state.tabId, url: state.url, scopeUrl: state.scopeUrl,
    startedAt: state.startedAt, elapsedMilliseconds: (state.finishedAt ?? Date.now()) - state.startedAt,
    summary: summarizeRecording(state.events), origins: [...new Set(state.events.filter((event) => event.kind === "navigate").map((event) => { try { return new URL(event.url).origin; } catch { return ""; } }).filter(Boolean))],
    needsPermission: state.needsPermission === true, proposal: state.proposal ?? null, error: state.error ?? null, errorReason: state.errorReason ?? null, finishReason: state.finishReason ?? null,
  };
}

// Stops listening on the page and turns the events into a proposal (or an explanation why none could be built).
async function finalizeRecording(state, reason) {
  const built = buildMacroFromRecording(state.events, state.scopeUrl);
  const finished = {
    ...state, phase: built.ok ? "proposed" : "failed", finishedAt: Date.now(), finishReason: reason, needsPermission: false,
    proposal: built.ok ? { sequence: built.sequence, stageCount: built.stageCount, scopeUrl: built.scopeUrl, scopeMode: built.scopeMode, origins: built.origins, idpOrigins: built.idpOrigins } : null,
    error: built.ok ? null : built.error, errorReason: built.ok ? null : built.reason ?? null,
  };
  await sendToRecordingDocument(state, { type: "KV_RECORD_STOP" });
  await setRecordBadge(state.tabId, built.ok ? "✓" : "!", built.ok ? t("鍵ハブ: 記録した手順を保存できます") : t("鍵ハブ: 手順を記録できませんでした"));
  return finished;
}

async function attachRecorderToDocument(state, captured) {
  try { await chrome.scripting.executeScript({ target: { tabId: state.tabId, frameIds: [0] }, files: ["content.js"] }); }
  catch { return { ...state, needsPermission: true }; }
  const attached = { ...state, previousDocumentId: state.documentId, documentId: captured.documentId, url: captured.url, needsPermission: false };
  const started = await sendToRecordingDocument(attached, { type: "KV_RECORD_START", recordId: state.recordId });
  const event = { kind: "navigate", url: captured.url, documentId: captured.documentId, hasCredentialFields: started?.hasCredentialFields !== false, at: Date.now() };
  const next = { ...attached, events: [...state.events, event].slice(-RECORD_LIMITS.maxEvents) };
  return isCompletionDocument(event) ? finalizeRecording(next, "DONE") : next;
}

// Polls the recording tab for a new top document (stage boundary) or the time limit while a recording runs.
function ensureRecordingWatcher() {
  if (recordingWatcher) return;
  recordingWatcher = (async () => {
    try {
      for (;;) {
        const state = await getRecording();
        if (!state || state.phase !== "recording") break;
        await mutateRecording(async (current) => {
          if (!current || current.phase !== "recording") return undefined;
          if (isRecordingExpired(current.startedAt)) return finalizeRecording(current, "RECORD_TIMEOUT");
          const captured = await captureTopDocument(current.tabId).catch(() => null);
          if (!captured) return current.needsPermission ? undefined : { ...current, needsPermission: true };
          if (captured.documentId === current.documentId) return current.needsPermission ? { ...current, needsPermission: false } : undefined;
          return attachRecorderToDocument(current, captured);
        });
        await sleep(250);
      }
    } finally { recordingWatcher = null; }
  })();
}

async function startRecording(tabId) {
  // The popup that asked belongs to this tab; tabs.get + .active does not depend on the window holding OS focus.
  const active = await chrome.tabs.get(tabId).catch(() => null);
  if (!active?.active || typeof active.windowId !== "number") return { ok: false, error: "TAB_CHANGED" };
  const existing = await getRecording();
  if (existing?.phase === "recording") return { ok: false, error: "RECORD_ACTIVE" };
  const captured = await captureTopDocument(tabId).catch(() => null);
  if (!captured) return { ok: false, error: "TAB_CHANGED" };
  const scopeUrl = scopeUrlOf(captured.url);
  if (!scopeUrl) return { ok: false, error: "RECORD_SCOPE_NOT_HTTPS" };
  const state = {
    recordId: crypto.randomUUID(), tabId, windowId: active.windowId, documentId: captured.documentId, url: captured.url, scopeUrl,
    startedAt: Date.now(), phase: "recording", events: [], needsPermission: false, proposal: null, error: null,
  };
  try { await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["content.js"] }); }
  catch { return { ok: false, error: "PERMISSION_REQUIRED" }; }
  const started = await sendToRecordingDocument(state, { type: "KV_RECORD_START", recordId: state.recordId });
  if (!started?.ok) return { ok: false, error: started?.error ?? "FORM_NOT_FOUND" };
  await mutateRecording(async () => state);
  await chrome.storage.session.remove(RECORD_SUGGESTION_KEY);
  await setRecordBadge(tabId, t("録"), t("鍵ハブ: ログイン手順を記録中"));
  ensureRecordingWatcher();
  return { ok: true, recordId: state.recordId };
}

function sanitizeRecordEvent(value) {
  if (!value || typeof value !== "object" || !RECORD_EVENT_KINDS.has(value.kind)) return null;
  if (value.kind !== "focus") return { kind: value.kind, at: Date.now() };
  const field = {};
  for (const key of FIELD_DESCRIPTOR_KEYS) field[key] = typeof value.field?.[key] === "string" ? value.field[key].slice(0, 256) : "";
  return { kind: "focus", field, at: Date.now() };
}

// content.js -> worker. Accepted only from the recording's own tab and top document.
async function appendRecordEvent(request, sender) {
  const event = sanitizeRecordEvent(request.event);
  if (!event) return { ok: false, error: "INVALID_REQUEST" };
  const result = await mutateRecording(async (current) => {
    if (!current || current.phase !== "recording" || current.recordId !== request.recordId) return undefined;
    if (sender.tab?.id !== current.tabId) return undefined;
    // The replaced document may report its submit (or Enter) after the watcher attached to the next one:
    // that report closes the stage it came from. Nothing else is taken from a document no longer current.
    const late = typeof sender.documentId === "string" && sender.documentId !== current.documentId;
    if (late && sender.documentId !== current.previousDocumentId) return undefined;
    const placed = late ? insertLateStageClose(current.events, event) : [...current.events, event];
    if (!placed) return undefined;
    if (isRecordingExpired(current.startedAt)) return finalizeRecording(current, "RECORD_TIMEOUT");
    const closesStage = (event.kind === "enter" || event.kind === "submit") && summarizeRecording(current.events).purposes.length > 0;
    // A submit in the 4th stage cannot be expressed by the DSL: stop here and keep the stage's inserts.
    if (closesStage && summarizeRecording(current.events).stages >= RECORD_LIMITS.maxStages) return finalizeRecording(current, "RECORD_STAGE_LIMIT");
    if (current.events.length >= RECORD_LIMITS.maxEvents) return finalizeRecording(current, "RECORD_TIMEOUT");
    return { ...current, events: placed };
  });
  ensureRecordingWatcher();
  return { ok: Boolean(result) };
}

async function stopRecording(recordId, keep) {
  const result = await mutateRecording(async (current) => {
    if (!current || current.recordId !== recordId) return undefined;
    if (!keep) { await sendToRecordingDocument(current, { type: "KV_RECORD_STOP" }); await setRecordBadge(current.tabId, "", t("鍵ハブから入力")); return null; }
    return current.phase === "recording" ? finalizeRecording(current, "DONE") : undefined;
  });
  if (!result && keep) return { ok: false, error: "RECORD_NOT_FOUND" };
  return result ? { ok: true, recording: describeRecording(result) } : { ok: true, recording: null };
}

// Alt+Shift+K in a document the recording lost access to (new origin / window) re-attaches the recorder there.
async function resumeRecordingFromHotkey(tab) {
  const state = await getRecording();
  if (!state || state.phase !== "recording" || !state.needsPermission || tab.id !== state.tabId) return false;
  const captured = await captureTopDocument(tab.id).catch(() => null);
  if (!captured) return false;
  await mutateRecording(async (current) => current?.phase === "recording" ? attachRecorderToDocument(current, captured) : undefined);
  ensureRecordingWatcher();
  return true;
}

function credentialsForScope(session, proposal) {
  const scopeOrigin = (() => { try { return new URL(proposal.scopeUrl).origin; } catch { return ""; } })();
  return session.credentials.filter((credential) => credential.urls.some((url) => { try { return new URL(url).origin === scopeOrigin; } catch { return false; } }) ||
    credential.autoTypeRules.some((rule) => autoTypeRuleMatchesUrl(rule, proposal.scopeUrl)))
    .map((credential) => ({ id: credential.id, title: credential.title, path: credential.path, usernameHint: usernameHint(credential.username),
      hasRule: credential.autoTypeRules.some((rule) => rule.scopeUrl === proposal.scopeUrl) }));
}

async function recordingStatus(tabId) {
  const state = await getRecording();
  if (state?.phase === "recording") ensureRecordingWatcher();
  const stored = await chrome.storage.session.get(RECORD_SUGGESTION_KEY);
  const suggestion = stored[RECORD_SUGGESTION_KEY];
  let suggested = false;
  if (suggestion && suggestion.tabId === tabId && suggestion.expiresAt > Date.now() && !state) suggested = true;
  if (suggestion && (suggestion.tabId === tabId || suggestion.expiresAt <= Date.now())) {
    await chrome.storage.session.remove(RECORD_SUGGESTION_KEY);
    await setRecordBadge(suggestion.tabId, "", t("鍵ハブから入力"));
  }
  const session = await getLiveSession();
  const recording = state ? { ...describeRecording(state), forThisTab: state.tabId === tabId, targets: state.proposal && session ? credentialsForScope(session, state.proposal) : [] } : null;
  return { ok: true, recording, suggested, unlocked: Boolean(session) };
}

// Popup "save as this site's macro": the unlocked session's entry gets the rule now (next hotkey replays it)
// and the PWA pulls the same proposal (KV_MACRO_PROPOSALS) to persist it in the encrypted vault.
async function saveRecording(recordId, entryId, newTitle) {
  return navigator.locks.request(MACRO_QUEUE_LOCK, async () => {
    const proposals = (await listMacroProposals()).proposals;
    if (proposals.length >= MAX_MACRO_PROPOSALS) return { ok: false, error: "EXTENSION_QUEUE_FULL" };
    return saveRecordingWithRoom(recordId, entryId, newTitle, proposals);
  });
}

async function saveRecordingWithRoom(recordId, entryId, newTitle, proposals) {
  const state = await getRecording();
  if (!state || state.recordId !== recordId || state.phase !== "proposed" || !state.proposal) return { ok: false, error: "RECORD_NOT_FOUND" };
  const proposal = state.proposal;
  const session = await getLiveSession();
  let title = typeof newTitle === "string" && newTitle.trim() ? newTitle.trim().slice(0, 200) : new URL(proposal.scopeUrl).hostname;
  if (entryId) {
    if (!session) return { ok: false, error: "LOCKED" };
    let rejection = { ok: false, error: "LOCKED" };
    const saved = await updateVaultSessionIfCurrent(session, current => {
      const credential = current.credentials.find(item => item.id === entryId);
      if (!credential) { rejection.error = "RECORD_SAVE_TARGET_REQUIRED"; return null; }
      const shortId = recordId.replace(/-/gu, "").slice(0, 12);
      const existing = credential.autoTypeRules.find(rule => rule.scopeUrl === proposal.scopeUrl);
      const rule = { id: existing?.id ?? `rec-${shortId}`, urlRuleId: existing?.urlRuleId ?? `rec-url-${shortId}`, sequence: proposal.sequence, enabled: true, scopeUrl: proposal.scopeUrl, scopeMode: proposal.scopeMode };
      const rules = credential.autoTypeRules.filter(item => item.id !== rule.id).map(({ id, urlRuleId, sequence, enabled, scopeUrl, scopeMode }) => ({ id, urlRuleId, sequence, enabled, scopeUrl, scopeMode }));
      rules.push(rule);
      if (rules.length > AUTO_TYPE_LIMITS.maxRulesPerEntry) { rejection.error = "RECORD_RULE_LIMIT"; return null; }
      try {
        const validatedRules = validateAutoTypeRules(rules);
        const idpOrigins = validateIdpOrigins([...credential.idpOrigins, ...proposal.idpOrigins]);
        credential.autoTypeRules = validatedRules;
        credential.idpOrigins = idpOrigins;
      } catch (error) {
        rejection = { ok: false, error: "RECORD_INVALID", reason: String(error?.message ?? error) };
        return null;
      }
      title = credential.title;
      return current;
    });
    if (!saved) return rejection;
  }
  const entry = { proposalId: crypto.randomUUID(), entryId: entryId || null, title, scopeUrl: proposal.scopeUrl, scopeMode: proposal.scopeMode, sequence: proposal.sequence, idpOrigins: proposal.idpOrigins, recordedAt: state.startedAt };
  await chrome.storage.local.set({ [MACRO_PROPOSALS_KEY]: [...proposals, entry] });
  await mutateRecording(async (current) => current?.recordId === recordId ? null : undefined);
  await setRecordBadge(state.tabId, "", t("鍵ハブから入力"));
  return { ok: true, proposalId: entry.proposalId, entryId: entry.entryId, sequence: entry.sequence };
}

// PWA (externally connectable, configured origin only) pulls the proposals saved from the popup.
async function listMacroProposals() {
  const stored = await chrome.storage.local.get(MACRO_PROPOSALS_KEY);
  const proposals = Array.isArray(stored[MACRO_PROPOSALS_KEY]) ? stored[MACRO_PROPOSALS_KEY] : [];
  return { ok: true, proposals };
}

function credentialHasRuleFor(session, pageUrl) {
  return session.credentials.some((credential) => credential.autoTypeRules.some((rule) => rule.enabled && autoTypeRuleMatchesUrl(rule, pageUrl)));
}

// Popup opened on a page with a matching entry that has no Auto-Type rule: watch for the first human key press there.
async function observeForRecordingSuggestion(tabId) {
  const session = await getLiveSession();
  if (!session || (await getRecording())) return { ok: true, observing: false, reason: "session" };
  // tabs.get instead of tabs.query({ currentWindow }): the popup that asked is the active tab's, whether or not the window has OS focus.
  const active = await chrome.tabs.get(tabId).catch(() => null);
  if (!active?.active) return { ok: true, observing: false, reason: "tab" };
  const captured = await captureTopDocument(tabId).catch(() => null);
  if (!captured || !scopeUrlOf(captured.url)) return { ok: true, observing: false, reason: "url" };
  if (matchingCredentials(session, captured.url).length === 0 || credentialHasRuleFor(session, captured.url)) return { ok: true, observing: false, reason: "candidates" };
  try { await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["content.js"] }); }
  catch { return { ok: true, observing: false, reason: "inject" }; }
  const observed = await sendToRecordingDocument({ tabId, documentId: captured.documentId }, { type: "KV_RECORD_OBSERVE" });
  return { ok: true, observing: observed?.ok === true, reason: observed?.ok === true ? null : "page" };
}

// content.js -> worker: a human started typing into a credential field of a page with a rule-less matching entry.
async function suggestRecording(sender) {
  const tabId = sender.tab?.id;
  const url = sender.url ?? sender.tab?.url ?? "";
  const session = await getLiveSession();
  if (typeof tabId !== "number" || !session || (await getRecording()) || !scopeUrlOf(url) || matchingCredentials(session, url).length === 0 || credentialHasRuleFor(session, url)) return { ok: false, error: "INVALID_REQUEST" };
  await chrome.storage.session.set({ [RECORD_SUGGESTION_KEY]: { tabId, url, expiresAt: Date.now() + 5 * 60_000 } });
  await setRecordBadge(tabId, t("記"), t("鍵ハブ: このログイン手順を記録しますか"));
  return { ok: true };
}

// Additional vault fields (PIN, confirmation number, digit challenges) for the two human-triggered fills
// only.
// Returns how many inputs were filled; the page receives one value per input and, for a digit box, only that
// digit.
async function fillExtraFields(tabId, documentId, credential) {
  const fields = credential.extraFields ?? [];
  if (fields.length === 0) return 0;
  const described = await chrome.tabs.sendMessage(tabId, { type: "KV_EXTRA_FIELDS_DESCRIBE" }, { documentId }).catch(() => null);
  if (!described?.ok || !Array.isArray(described.inputs)) return 0;
  const plan = planExtraFields(described.inputs, fields.map((field) => ({ label: field.label, digits: digitLength(field.value) })));
  const block = digitBoxes(described.inputs);
  if (plan.length === 0 && block.length === 0) return 0;
  const fills = plan.map((item) => ({ index: item.input, value: extraFieldValue(fields[item.field].value, item.position) }));
  const result = await chrome.tabs.sendMessage(tabId, { type: "KV_EXTRA_FIELDS_FILL", probeId: described.probeId, fills, block }, { documentId }).catch(() => null);
  return result?.ok ? result.filled : 0;
}

async function performAutoType(tabId, captured, credential) {
  const [activeBeforeInjection] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (activeBeforeInjection?.id !== tabId) return { ok: false, error: "TAB_CHANGED" };
  await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["content.js"] });
  const finalCapture = await captureTopDocument(tabId).catch(() => null);
  const [activeBeforeFill] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (activeBeforeFill?.id !== tabId || !finalCapture || finalCapture.documentId !== captured.documentId || finalCapture.url !== captured.url) return { ok: false, error: "TAB_CHANGED" };
  try {
    const matchingRules = credential.autoTypeRules.filter((rule) => rule.enabled && autoTypeRuleMatchesUrl(rule, captured.url));
    if (matchingRules.length > 1) return macroFallback("MULTIPLE_RULES");
    // A declared multi-stage rule ({ENTER}/{NEXT}) takes precedence: the single-form fill would otherwise stop before the first submit.
    // So does a rule naming an additional field ({S:label}): the person chose which box gets it, and the heading guess must not run first.
    if (matchingRules.length === 1 && matchingRules[0].steps.some((step) => step.type === "submit" || step.purpose === "extra")) return await executeSavedAutoTypeRule(tabId, captured, credential, matchingRules[0]);
    const extraFilled = await fillExtraFields(tabId, captured.documentId, credential);
    const standard = await chrome.tabs.sendMessage(tabId, {
      type: "KV_AUTO_TYPE_SELECTED",
      source: "manual-hotkey",
      username: credential.username,
      password: credential.password,
    }, { documentId: captured.documentId });
    if (standard?.ok) {
      await rememberFilledLogin(tabId, captured.documentId, captured.url, credential).catch(() => undefined);
      return { ...standard, extraFilled };
    }
    // A final-approval page asks only for a PIN or digits: no password field there is not a failure.
    if (extraFilled > 0 && standard?.fallback?.reason === "PASSWORD_FIELD_NOT_FOUND") return { ok: true, strategy: "extra-fields", extraFilled, submitted: false };
    if (matchingRules.length !== 1) return macroFallback(standard?.fallback?.reason ?? "NO_MATCHING_RULE");
    return await executeSavedAutoTypeRule(tabId, captured, credential, matchingRules[0]);
  } catch {
    return macroFallback("FORM_NOT_FOUND");
  }
}

async function runAutoTypeCommand() {
  const session = await getLiveSession();
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id && await resumeRecordingFromHotkey(tab)) return;
  if (!session || !tab?.id) { if (tab?.id) await openAutoTypeChooser(tab.id, session ? "NO_ACTIVE_TAB" : "LOCKED"); return; }
  const resumed = await resumeExecutionFromHotkey(session, tab);
  if (resumed) { if (!resumed.ok && !resumed.resumable) await openAutoTypeChooser(tab.id, resumed.error ?? "AUTO_TYPE_RULE_REQUIRED"); return; }
  const captured = await captureTopDocument(tab.id).catch(() => null);
  if (!captured) { await openAutoTypeChooser(tab.id, "TAB_CHANGED"); return; }
  const policy = classifyAutofillUrl(captured.url);
  if (!policy.allowed) { await openAutoTypeChooser(tab.id, "URL_NOT_ALLOWED"); return; }
  const matches = matchingAutoTypeCredentials(session, captured.url);
  if (policy.transport === "lan-http") { await openAutoTypeChooser(tab.id, "LAN_HTTP_CONFIRMATION_REQUIRED"); return; }
  if (matches.length !== 1) { await openAutoTypeChooser(tab.id, matches.length ? "MULTIPLE_CANDIDATES" : "NO_CANDIDATE"); return; }
  const result = await performAutoType(tab.id, captured, matches[0].credential);
  if (!result?.ok) await openAutoTypeChooser(tab.id, result?.fallback?.reason ?? result?.error ?? "AUTO_TYPE_RULE_REQUIRED", result?.fallback ?? null);
  else if (result.resumable) await openAutoTypeChooser(tab.id, "PERMISSION_REQUIRED");
}

async function brokerFetch(path, init = {}) {
  const settings = await getSettings();
  const baseUrl = normalizeLoopbackBrokerUrl(settings.brokerUrl);
  if (!settings.aiBrokerEnabled || !baseUrl || !isValidIntegrationToken(settings.integrationToken)) throw new Error("BROKER_NOT_CONFIGURED");
  const response = await authenticatedBrokerFetch(baseUrl, settings.integrationToken, path, init);
  if (response.status === 409 && /^\/v1\/apps\/[^/]+\/handoff\/[^/]+\/result$/.test(path)) {
    const body = await response.json().catch(() => null);
    if (body?.error === "DELIVERY_PROTOCOL_MISMATCH") throw new Error("DELIVERY_PROTOCOL_MISMATCH");
  }
  if (!response.ok) throw new Error(`BROKER_HTTP_${response.status}`);
  return response;
}

async function revokeBrokerSession(session) {
  if (!session?.brokerSessionId) return;
  try {
    await brokerFetch(`/v1/session/${encodeURIComponent(session.brokerSessionId)}/revoke`, { method: "POST", body: "{}" });
  } catch {
    // Local secrets are cleared even when the loopback broker is unavailable.
  }
}

// Both queues that hold a human decision are reported the same way when the vault locks or the
// session expires: AI fill requests and local-app handoffs end at the broker instead of expiring silently.
/**
 * AI fill requests only. They target a tab that is open right now and are answered from the live
 * session, so a lock ends them; there is nothing left to approve later.
 */
async function failAiPendingRequests(errorCode) {
  const stored = await chrome.storage.session.get(PENDING_KEY);
  const pending = Array.isArray(stored[PENDING_KEY]) ? stored[PENDING_KEY] : [];
  for (const request of pending) await reportBrokerFailure(request, errorCode);
}

/** Both queues. Used where the requests really cannot outlive the event (see `failAiPendingRequests`). */
async function failPendingRequests(errorCode) {
  await failAiPendingRequests(errorCode);
  await failStoredHandoffs(errorCode);
}

async function clearBrokerState(session, revoke = true) {
  if (revoke) await revokeBrokerSession(session);
  approvalHandles.clear();
  await chrome.storage.session.remove([PENDING_KEY, HANDOFF_GRANT_KEY]);
  // The badge is not cleared here: a handoff kept across the lock is still waiting for a person.
  // The colour follows the vault, which this teardown does not itself decide -- KV_LOCK removes the
  // session after calling here and repaints, while a session handover keeps one alive.
  await updateBadge(await isVaultLocked());
}

// ---- Local-app handoff (registered loopback apps such as Mail-Thunder): background/handoff.js ----
let clearHandoffApprovalSnapshots = () => {};
const handoff = createHandoff({
  brokerFetch, getLiveSession, getSettings, aiPendingKey: PENDING_KEY,
  handoffCandidates, usernameHint, isValidIntegrationToken, isLoopbackDeliverUrl, generateMailboxPassword,
  getPasswordCaptureCount: pendingPasswordCaptureCount,
  // The grants live encrypted inside the vault, so they arrive with the unlocked session and
  // disappear with it. A locked vault therefore cannot even be asked whether an app is allowed.
  getAppGrants: async () => (await getLiveSession())?.appGrants ?? [],
});
clearHandoffApprovalSnapshots = handoff.clearApprovalSnapshots;
const { storedHandoffs, updateBadge, pollAppHandoffs, handoffContext, denyAppHandoff, approveAppHandoff, failStoredHandoffs,
  pollRotations, rotationRecords, ackRotationRecords, grantRecords } = handoff;

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "session" || !(SESSION_KEY in changes || PASSWORD_CAPTURE_QUEUE_KEY in changes || PASSWORD_CAPTURE_LOCKED_QUEUE_KEY in changes)) return;
  if (SESSION_KEY in changes) clearHandoffApprovalSnapshots();
  if (PASSWORD_CAPTURE_QUEUE_KEY in changes || PASSWORD_CAPTURE_LOCKED_QUEUE_KEY in changes) {
    void schedulePasswordCaptureExpiry().catch(() => undefined);
  }
  void isVaultLocked().then(updateBadge).catch(() => undefined);
});

// ---- Pairing a local app: background/app-pairing.js ----
// Nothing can be approved while locked. The broker is told only that the vault is locked, so that the app can
// tell "please unlock" apart from "please approve".
const appPairing = createAppPairing({
  brokerFetch, getLiveSession, getSettings,
  onChanged: async () => { await updateBadge(await isVaultLocked()); },
});
const { pollPairings, pairingContext, approvePairing, denyPairing, listPairedApps, revokePairedApp } = appPairing;

async function getLiveSession() {
  const result = await chrome.storage.session.get(SESSION_KEY);
  const session = result[SESSION_KEY];
  if (isLiveVaultSession(session)) return session;
  const recovered = await navigator.locks.request(SESSION_LIFECYCLE_LOCK, async () => {
    const currentRecord = await chrome.storage.session.get(SESSION_KEY);
    const current = currentRecord[SESSION_KEY];
    if (isLiveVaultSession(current)) return current;
    if (session ? !isSameVaultSession(current, session) : current) return null;
    if (current) {
      await failAiPendingRequests("LOCKED"); await revokeBrokerSession(current);
      await clearPasswordCaptureState().catch(() => {
        console.warn("Password capture cleanup is deferred; its session data remains for a later retry.");
      });
    } else await clearPasswordCaptureState().catch(() => {
      console.warn("Password capture cleanup is deferred; its session data remains for a later retry.");
    });
    const finalRecord = await chrome.storage.session.get(SESSION_KEY);
    const finalSession = finalRecord[SESSION_KEY];
    if (isLiveVaultSession(finalSession)) return finalSession;
    if (current ? !isSameVaultSession(finalSession, current) : finalSession) return null;
    approvalHandles.clear();
    clearHandoffApprovalSnapshots();
    // HANDOFF_PENDING_KEY is deliberately kept: a local-app request survives the lock and is
    // approved after the next unlock, or reported LOCKED when its own 120 s runs out. The grant
    // never survives -- a delivery must be authorised inside an unlocked session.
    await chrome.storage.session.remove([SESSION_KEY, PENDING_KEY, AUTO_TYPE_NOTICE_KEY, HANDOFF_GRANT_KEY, AUTO_TYPE_SUBMIT_KEY, EXECUTIONS_KEY, USE_ONLY_ITEMS_KEY]);
    await updateBadge(true);
    return null;
  });
  return recovered ?? requestDesktopVaultSession();
}

// Why the last ask failed, for the popup: "not connected" and "not genuine" need the person, "locked" does not.
let desktopTrouble = null;
const DESKTOP_PAIRING_KEY = "desktopPairingWaiting";
const desktopConnection = createDesktopConnection({
  send: (message) => chrome.runtime.sendNativeMessage(NATIVE_FILL_HOST, message),
  loadFillKey: () => loadFillKey(),
  trustedApp: {
    get: async () => idbRequest((await fillKeyStore("readonly")).get("desktop-app")),
    set: async (publicKey) => idbRequest((await fillKeyStore("readwrite")).put(publicKey, "desktop-app")),
  },
  waiting: {
    get: async () => (await chrome.storage.session.get(DESKTOP_PAIRING_KEY))[DESKTOP_PAIRING_KEY],
    set: (value) => value ? chrome.storage.session.set({ [DESKTOP_PAIRING_KEY]: value }) : chrome.storage.session.remove(DESKTOP_PAIRING_KEY),
  },
});

/** The settings page and the popup talk to the connection through these. */
async function desktopConnectionMessage(request) {
  try {
    if (request.type === "KV_DESKTOP_STATUS") return { ok: true, connected: await desktopConnection.connected(), trouble: desktopTrouble };
    if (request.type === "KV_DESKTOP_CONNECT") return { ok: true, ...await desktopConnection.start() };
    await desktopConnection.finish(request.same === true, request.code);
    if (request.same === true) { desktopTrouble = null; desktopSessionGate.reset(); }
    return { ok: true };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : "DESKTOP_SESSION_UNAVAILABLE" };
  }
}

async function requestDesktopVaultSession() {
  return desktopSessionGate.run(async () => {
    try {
      const { answer, key } = await desktopConnection.session();
      if (!answer.capsule) throw new Error("INVALID_DESKTOP_SESSION");
      const plain = await openUseOnlyCapsuleWeb(answer.capsule, key.privateKey, []);
      const encoded = plain?.fields?.find(field => field?.label === "vault-session-v1" && typeof field.value === "string")?.value;
      const payload = JSON.parse(encoded ?? "null");
      if (!Array.isArray(payload?.credentials) || !Array.isArray(payload?.fillItems)) throw new Error("INVALID_DESKTOP_SESSION");
      if (payload.credentials.length > MAX_CREDENTIALS || payload.fillItems.length > MAX_FILL_ITEMS) throw new Error("INVALID_DESKTOP_SESSION");
      const credentials = payload.credentials.map(validateCredential);
      const fillItems = payload.fillItems.map(validateFillItem);
      if (credentials.some(item => item === null) || fillItems.some(item => item === null)) throw new Error("INVALID_DESKTOP_SESSION");
      const expiresAt = Math.min(Number(answer.expires_at), Date.now() + 5 * 60_000);
      if (expiresAt <= Date.now()) throw new Error("DESKTOP_SESSION_EXPIRED");
      const passwordCapture = payload.passwordCapture;
      if (!passwordCapture || typeof passwordCapture.id !== "string" || typeof passwordCapture.publicKey !== "string") throw new Error("INVALID_DESKTOP_SESSION");
      const next = { credentials, fillItems, expiresAt, appGrants: validateAppGrants(payload.appGrants), passwordCapture, sessionGeneration: crypto.randomUUID(), source: "desktop" };
      await storeNewVaultSession(next);
      desktopTrouble = null;
      return next;
    } catch (error) {
      desktopTrouble = error instanceof Error ? error.message : "DESKTOP_SESSION_UNAVAILABLE";
      throw new Error("DESKTOP_SESSION_UNAVAILABLE");
    }
  });
}

async function lockDesktopSessionWhenNeeded() {
  const session = (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
  if (!isLiveVaultSession(session) || session.source !== "desktop") return;
  const state = await chrome.runtime.sendNativeMessage(NATIVE_FILL_HOST, { type: "vault.session_state" }).catch(() => ({ status: "locked" }));
  if (state?.status === "unlocked") return;
  siteRotationTickets.clear();
  await failAiPendingRequests("LOCKED");
  await clearBrokerState(session, true);
  await navigator.locks.request(SESSION_LIFECYCLE_LOCK, async () => {
    const latest = (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
    if (isSameVaultSession(latest, session)) await chrome.storage.session.remove([SESSION_KEY, AUTO_TYPE_NOTICE_KEY, AUTO_TYPE_SUBMIT_KEY, EXECUTIONS_KEY, USE_ONLY_ITEMS_KEY]);
  });
  await clearPasswordCaptureState();
  await updateBadge(true);
}

async function registerBrokerSession(session, activeTab) {
  const settings = await getSettings();
  if (!settings.aiBrokerEnabled) return session;
  const entries = metadataForActiveOrigin(session.credentials, activeTab.origin);
  const body = {
    activeTab,
    entries,
    expiresAt: session.expiresAt,
  };
  const response = await brokerFetch("/v1/session", { method: "POST", body: JSON.stringify(body) });
  const result = await response.json();
  if (typeof result.sessionId !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(result.sessionId) || typeof result.expiresAt !== "number") throw new Error("INVALID_BROKER_SESSION");
  const binding = { brokerSessionId: result.sessionId, brokerExpiresAt: result.expiresAt, brokerActiveTab: activeTab };
  const updated = await updateVaultSessionIfCurrent(session, current => ({ ...current, ...binding }));
  if (!updated) {
    await revokeBrokerSession(binding);
    throw new Error("VAULT_SESSION_CHANGED");
  }
  return updated;
}

function validatePendingRequest(value, brokerSessionId, sessionExpiresAt) {
  if (!value || typeof value !== "object") return null;
  const { requestId, sessionId, credentialId, activeTab, createdAt, expiresAt, kind } = value;
  if (
    typeof requestId !== "string" || sessionId !== brokerSessionId ||
    typeof createdAt !== "number" || typeof expiresAt !== "number" || expiresAt <= Date.now() || expiresAt > sessionExpiresAt ||
    !activeTab || typeof activeTab !== "object" || typeof activeTab.origin !== "string" || typeof activeTab.tabId !== "number" ||
    typeof activeTab.windowId !== "number" || typeof activeTab.documentId !== "string"
  ) return null;
  const policy = classifyAutofillUrl(activeTab.origin);
  if (!policy.allowed || policy.origin !== activeTab.origin) return null;
  const pending = { requestId, sessionId, activeTab, createdAt, expiresAt };
  if (kind === "card_fill") {
    const expected = value.expected;
    if (policy.transport !== "https" || !expected || typeof expected !== "object" || Array.isArray(expected) ||
      Object.entries(expected).some(([key, item]) => !["host", "merchant", "amount", "currency"].includes(key) || typeof item !== "string" || item.length > 253)) return null;
    return { ...pending, kind, expected };
  }
  return typeof credentialId === "string" ? { ...pending, credentialId } : null;
}

async function pollBroker() {
  let session = await getLiveSession();
  const settings = await getSettings();
  if (!session || !settings.aiBrokerEnabled) {
    await updateBadge(!session);
    return [];
  }
  if (!session.brokerSessionId) return [];
  const response = await brokerFetch(`/v1/requests/pending?sessionId=${encodeURIComponent(session.brokerSessionId)}`);
  const result = await response.json();
  const rawRequests = Array.isArray(result.requests) ? result.requests : [];
  for (const request of rawRequests) {
    if (request?.sessionId === session.brokerSessionId && typeof request.requestId === "string" && typeof request.expiresAt === "number" && request.expiresAt <= Date.now()) {
      await reportBrokerFailure(request, "INTERNAL_ERROR");
    }
  }
  const pending = rawRequests
    .map((request) => validatePendingRequest(request, session.brokerSessionId, session.expiresAt)).filter(Boolean);
  await chrome.storage.session.set({ [PENDING_KEY]: pending });
  await updateBadge();
  return pending;
}

async function postBrokerResult(request, body) {
  return brokerFetch(`/v1/requests/${encodeURIComponent(request.requestId)}/result`, { method: "POST", body: JSON.stringify({ sessionId: request.sessionId, ...body }) });
}

async function beginBrokerExecution(request) {
  const response = await postBrokerResult(request, { status: "executing" });
  const body = await response.json();
  if (typeof body.executionToken !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(body.executionToken)) throw new Error("INVALID_EXECUTION_TOKEN");
  return body.executionToken;
}

async function reportBrokerFailure(request, errorCode) {
  try {
    const executionToken = await beginBrokerExecution(request);
    await postBrokerResult(request, { status: "failed", executionToken, errorCode });
  } catch {
    // The broker expiry remains fail-closed when a redacted result cannot be delivered.
  }
}

async function consumePending(requestId) {
  const stored = await chrome.storage.session.get(PENDING_KEY);
  const pending = Array.isArray(stored[PENDING_KEY]) ? stored[PENDING_KEY] : [];
  const nextPending = pending.filter((request) => request.requestId !== requestId);
  for (const [id, handle] of approvalHandles.entries()) if (handle.requestId === requestId) approvalHandles.delete(id);
  await chrome.storage.session.set({ [PENDING_KEY]: nextPending });
  await updateBadge();
}

async function captureTopDocument(tabId, { requireDocumentId = true } = {}) {
  const results = await chrome.scripting.executeScript({
    target: { tabId, frameIds: [0] },
    func: () => ({ url: location.href, isTop: window.top === window }),
  });
  const result = results[0];
  if (!result?.result?.isTop || typeof result.result.url !== "string" ||
      (requireDocumentId && !result.documentId)) throw new Error("NO_ACTIVE_TAB");
  return { documentId: result.documentId, url: result.result.url };
}

async function dropBrokerBinding(session) {
  await clearBrokerState(session, true);
  return updateVaultSessionIfCurrent(session, withoutBrokerBinding);
}

function withoutBrokerBinding(current) {
  const { brokerSessionId, brokerExpiresAt, brokerActiveTab, ...rest } = current;
  return rest;
}

async function bindBrokerToActiveTabUnlocked(session, tabId) {
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  // Fail closed: when the active document cannot be verified (tab switched, page still loading, no host access),
  // a previously registered broker session must not stay bound to a document we can no longer vouch for.
  if (!activeTab?.id || activeTab.id !== tabId || typeof activeTab.windowId !== "number") {
    if (session.brokerSessionId) await dropBrokerBinding(session);
    throw new Error("NO_ACTIVE_TAB");
  }
  let captured;
  try { captured = await captureTopDocument(tabId); }
  catch (error) {
    if (session.brokerSessionId) await dropBrokerBinding(session);
    throw error;
  }
  const page = new URL(captured.url);
  const policy = classifyAutofillUrl(captured.url);
  if (!policy.allowed) {
    await dropBrokerBinding(session);
    throw new Error("URL_NOT_ALLOWED");
  }
  const binding = { origin: page.origin, tabId, windowId: activeTab.windowId, documentId: captured.documentId };
  const previous = session.brokerActiveTab;
  if (session.brokerSessionId && previous?.origin === binding.origin && previous.tabId === binding.tabId && previous.windowId === binding.windowId && previous.documentId === binding.documentId) return session;
  const clean = await dropBrokerBinding(session);
  if (!clean) throw new Error("VAULT_SESSION_CHANGED");
  return registerBrokerSession(clean, binding);
}

let brokerBindingQueue = Promise.resolve();

function bindBrokerToActiveTab(_session, tabId) {
  const operation = brokerBindingQueue.then(async () => {
    const latestSession = await getLiveSession();
    if (!latestSession) throw new Error("LOCKED");
    return bindBrokerToActiveTabUnlocked(latestSession, tabId);
  });
  brokerBindingQueue = operation.then(() => undefined, () => undefined);
  return operation;
}

async function paymentDocument(request, tabId) {
  if (tabId !== request.activeTab.tabId) return null;
  const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (active?.id !== tabId || active.windowId !== request.activeTab.windowId) return null;
  const captured = await captureTopDocument(tabId).catch(() => null);
  if (!captured || captured.documentId !== request.activeTab.documentId || new URL(captured.url).origin !== request.activeTab.origin) return null;
  return captured;
}

async function rejectPayment(request, error, brokerError = error) {
  await reportBrokerFailure(request, brokerError);
  await consumePending(request.requestId);
  return { ok: false, error };
}

const paymentCards = session => (session.fillItems ?? []).filter(item => item.kind === "card" &&
  item.fields.some(field => field.purpose === "card-number" && typeof field.value === "string" && /[0-9]/u.test(field.value)));

async function paymentApprovalContext(session, request, tabId) {
  if (session.brokerSessionId !== request.sessionId || request.expiresAt <= Date.now()) return { ok: false, error: "EXPIRED" };
  const captured = await paymentDocument(request, tabId);
  if (!captured) return rejectPayment(request, "PAYMENT_CHANGED");
  const cards = paymentCards(session).map(({ id, title, path, fields }) => ({
    id, title, path, securityCode: fields.some(field => field.purpose === "card-cvc" && field.value),
  }));
  if (cards.length === 0) return rejectPayment(request, "FORM_NOT_FOUND");
  const observe = hosted => chrome.tabs.sendMessage(tabId, {
    type: "KV_OBSERVE_PAYMENT", requestId: request.requestId, expected: request.expected, hosted,
  }, { documentId: captured.documentId });
  let result = await chrome.scripting.executeScript({
    target: { tabId, documentIds: [captured.documentId] }, files: ["structured-fill.js", "content.js"],
  }).then(() => observe(false))
    .catch(() => null);
  let stripeFrames = null;
  if (result?.error === "PAYMENT_NOT_FOUND" && result.crossOriginFrame) {
    const topOrigin = new URL(captured.url).origin;
    const documentIds = await stripePaymentDocuments(tabId, topOrigin).catch(() => []);
    if (documentIds.length === 0) return rejectPayment(request, "PAYMENT_FRAME_UNSUPPORTED", "PAYMENT_NOT_FOUND");
    result = await observe(true).catch(() => null);
    if (result?.ok) {
      stripeFrames = await observeStripeFrames(tabId, topOrigin, documentIds, result.paymentId, request.requestId).catch(() => null);
      if (!stripeFrames) return rejectPayment(request, "PAYMENT_FRAME_UNSUPPORTED", "PAYMENT_NOT_FOUND");
    }
  }
  if (result?.manualSelectionNeeded) return { ok: false, manualSelectionNeeded: true };
  if (!result?.ok) return rejectPayment(request, result?.error === "PAYMENT_MISMATCH" ? result.error : "PAYMENT_NOT_FOUND");
  const host = new URL(captured.url).hostname;
  if (result.payment?.host !== host) return rejectPayment(request, "PAYMENT_CHANGED");
  for (const [id, existing] of approvalHandles) {
    if (existing.requestId === request.requestId || existing.expiresAt <= Date.now()) approvalHandles.delete(id);
  }
  const approvalId = crypto.randomUUID();
  approvalHandles.set(approvalId, {
    requestId: request.requestId, tabId, documentId: captured.documentId, url: captured.url, paymentId: result.paymentId,
    stripeFrames,
    manualTotal: result.manualTotal ? { amount: result.payment.amount, currency: result.payment.currency } : null,
    expiresAt: Math.min(request.expiresAt, Date.now() + 30_000),
  });
  return { ok: true, kind: "card_fill", approvalId, host, merchant: result.payment.merchant,
    amount: result.payment.amount, currency: result.payment.currency, manualTotal: result.manualTotal === true, cards,
    paymentOrigin: stripeFrames ? STRIPE_PAYMENT_ORIGIN : null };
}

async function approvePayment(session, request, handle, approvalId, tabId, choice) {
  if (handle.expiresAt <= Date.now() || request.expiresAt <= Date.now() || handle.tabId !== tabId ||
    session.brokerSessionId !== request.sessionId) return { ok: false, error: "EXPIRED" };
  const item = paymentCards(session).find(card => card.id === choice?.itemId);
  if (!item) return { ok: false, error: "FORM_NOT_FOUND" };
  const manualTotal = choice?.manualTotal;
  if (handle.manualTotal && (typeof manualTotal?.amount !== "string" ||
    !/^(?:0|[1-9][0-9]{0,9})(?:\.[0-9]{1,3})?$/u.test(manualTotal.amount) ||
    Number(manualTotal.amount) !== Number(handle.manualTotal.amount) || manualTotal.currency !== handle.manualTotal.currency)) {
    return { ok: false, error: "PAYMENT_MISMATCH" };
  }
  if (!approvalHandles.delete(approvalId)) return { ok: false, error: "EXPIRED" };
  let executionToken;
  try { executionToken = await beginBrokerExecution(request); }
  catch { await consumePending(request.requestId); return { ok: false, error: "EXPIRED" }; }
  const captured = await paymentDocument(request, tabId).catch(() => null);
  const latest = await getLiveSession().catch(() => null);
  const available = latest && paymentCards(latest).find(card => card.id === item.id);
  let result = { ok: false, error: latest ? "PAYMENT_CHANGED" : "LOCKED" };
  if (captured?.url === handle.url && captured.documentId === handle.documentId &&
    available && isSameVaultSession(latest, session) && latest.brokerSessionId === request.sessionId && handle.expiresAt > Date.now()) {
    const fields = choice.includeSecurityCode === true ? available.fields : available.fields.filter(field => field.purpose !== "card-cvc");
    const topOrigin = new URL(handle.url).origin;
    const includeSecurityCode = choice.includeSecurityCode === true;
    const stripeReady = !handle.stripeFrames ||
      await checkStripeFrames(tabId, topOrigin, handle.stripeFrames, handle.paymentId).catch(() => false);
    if (stripeReady) {
      // A hosted approval consumes the top document observation without giving that document any card data.
      result = await chrome.tabs.sendMessage(tabId, {
        type: "KV_FILL_PAYMENT", paymentId: handle.paymentId,
        ...(handle.stripeFrames ? {} : { fields, includeSecurityCode }), manualTotal,
      }, { documentId: handle.documentId }).catch(() => ({ ok: false, error: "PAYMENT_CHANGED" }));
      if (result?.ok && handle.stripeFrames) {
        const stillUnlocked = await getLiveSession().catch(() => null);
        const current = stillUnlocked && isSameVaultSession(stillUnlocked, latest) && stillUnlocked.brokerSessionId === request.sessionId;
        const filled = current && await fillStripeFrames(tabId, topOrigin, handle.stripeFrames,
          handle.paymentId, fields, includeSecurityCode).catch(() => false);
        result = filled ? { ok: true } : { ok: false, error: current ? "PAYMENT_CHANGED" : "LOCKED" };
      }
    }
    if (result?.ok) {
      await scrubFillItem(latest, item.id, false).catch(() => undefined);
      await recordFillUse(item.id);
    }
  }
  const error = ["PAYMENT_EXPIRED", "PAYMENT_CHANGED", "FORM_NOT_FOUND", "LOCKED"].includes(result?.error) ? result.error : "PAYMENT_CHANGED";
  await postBrokerResult(request, result?.ok ? { status: "filled", executionToken } : { status: "failed", executionToken, errorCode: error }).catch(() => undefined);
  await consumePending(request.requestId);
  return result?.ok ? { ok: true } : { ok: false, error };
}

async function approvalContext(requestId, tabId) {
  const session = await getLiveSession();
  if (!session) return { ok: false, error: "LOCKED" };
  const stored = await chrome.storage.session.get(PENDING_KEY);
  const request = (stored[PENDING_KEY] ?? []).find((item) => item.requestId === requestId);
  if (request?.kind === "card_fill") return paymentApprovalContext(session, request, tabId);
  const credential = session.credentials.find((item) => item.id === request?.credentialId);
  if (!request || !credential) return { ok: false, error: "EXPIRED" };
  if (request.expiresAt <= Date.now()) {
    await reportBrokerFailure(request, "INTERNAL_ERROR"); await consumePending(request.requestId);
    return { ok: false, error: "EXPIRED" };
  }
  let captured;
  try { captured = await captureTopDocument(tabId); }
  catch { return { ok: false, error: "NO_ACTIVE_TAB" } }
  const actualOrigin = (() => { try { return new URL(captured.url).origin; } catch { return ""; } })();
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const eligible = activeTab?.id === request.activeTab.tabId && activeTab?.windowId === request.activeTab.windowId && tabId === request.activeTab.tabId &&
    captured.documentId === request.activeTab.documentId && exactAllowedPageMatch(captured.url, request.activeTab.origin) &&
    credential.urls.some((url) => exactAllowedPageMatch(request.activeTab.origin, url));
  if (!eligible) {
    await reportBrokerFailure(request, "URL_MISMATCH");
    await consumePending(request.requestId);
    return { ok: true, eligible: false, actualOrigin, expectedOrigin: request.activeTab.origin, title: credential.title, path: credential.path, usernameHint: usernameHint(credential.username), fields: [t("ログインID"), t("パスワード")], error: "URL_MISMATCH" };
  }
  const approvalId = crypto.randomUUID();
  const policy = classifyAutofillUrl(captured.url);
  approvalHandles.set(approvalId, { approvalId, requestId, tabId, documentId: captured.documentId, url: captured.url,
    lanHttp: policy.transport === "lan-http", lanRisk: policy.risk, expiresAt: Math.min(request.expiresAt, Date.now() + APPROVAL_MS) });
  return { ok: true, eligible: true, approvalId, actualOrigin, expectedOrigin: request.activeTab.origin, title: credential.title,
    path: credential.path, usernameHint: usernameHint(credential.username), fields: [t("ログインID"), t("パスワード")],
    lanHttp: policy.transport === "lan-http", lanRisk: policy.risk };
}

async function approveAiRequest(approvalId, tabId, lanHttpConfirmed, cardChoice) {
  const session = await getLiveSession();
  if (!session) return { ok: false, error: "LOCKED" };
  const stored = await chrome.storage.session.get(PENDING_KEY);
  const handle = approvalHandles.get(approvalId);
  const request = (stored[PENDING_KEY] ?? []).find((item) => item.requestId === handle?.requestId);
  if (handle && request?.kind === "card_fill") return approvePayment(session, request, handle, approvalId, tabId, cardChoice);
  const credential = session.credentials.find((item) => item.id === request?.credentialId);
  if (!handle || !request || !credential || handle.expiresAt <= Date.now() || request.expiresAt <= Date.now() || handle.tabId !== tabId) {
    if (request) { await reportBrokerFailure(request, session ? "INTERNAL_ERROR" : "LOCKED"); await consumePending(request.requestId); }
    return { ok: false, error: "EXPIRED" };
  }
  if (handle.lanHttp && lanHttpConfirmed !== true) return { ok: false, error: "LAN_HTTP_CONFIRMATION_REQUIRED" };
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (activeTab?.id !== tabId || activeTab.windowId !== request.activeTab.windowId) {
    await reportBrokerFailure(request, "NO_ACTIVE_TAB"); await consumePending(request.requestId);
    return { ok: false, error: "NO_ACTIVE_TAB" };
  }
  let captured;
  try { captured = await captureTopDocument(tabId); }
  catch {
    await reportBrokerFailure(request, "NO_ACTIVE_TAB"); await consumePending(request.requestId);
    return { ok: false, error: "NO_ACTIVE_TAB" };
  }
  if (captured.documentId !== handle.documentId || captured.url !== handle.url || captured.documentId !== request.activeTab.documentId ||
    !exactAllowedPageMatch(captured.url, request.activeTab.origin) || !credential.urls.some((url) => exactAllowedPageMatch(request.activeTab.origin, url))) {
    await reportBrokerFailure(request, "URL_MISMATCH"); await consumePending(request.requestId);
    return { ok: false, error: "URL_MISMATCH" };
  }
  let executionToken;
  try { executionToken = await beginBrokerExecution(request); }
  catch { await consumePending(request.requestId); return { ok: false, error: "INTERNAL_ERROR" }; }
  const finalCapture = await captureTopDocument(tabId).catch(() => null);
  if (!finalCapture || finalCapture.documentId !== captured.documentId || finalCapture.url !== captured.url) {
    await postBrokerResult(request, { status: "failed", executionToken, errorCode: "URL_MISMATCH" }).catch(() => undefined);
    await consumePending(request.requestId);
    return { ok: false, error: "URL_MISMATCH" };
  }
  await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["content.js"] });
  let fill;
  try {
    fill = await chrome.tabs.sendMessage(tabId, { type: "KV_FILL_SELECTED", source: "ai-approved", username: credential.username, password: credential.password }, { documentId: captured.documentId });
  } catch { fill = { ok: false, error: "FORM_NOT_FOUND" } }
  await postBrokerResult(request, fill?.ok ? { status: "filled", executionToken } : { status: "failed", executionToken, errorCode: "FORM_NOT_FOUND" }).catch(() => undefined);
  await consumePending(request.requestId);
  return { ok: Boolean(fill?.ok), error: fill?.error };
}

async function denyAiRequest(requestId) {
  const stored = await chrome.storage.session.get(PENDING_KEY);
  const request = (stored[PENDING_KEY] ?? []).find((item) => item.requestId === requestId);
  if (!request) return { ok: false, error: "EXPIRED" };
  await postBrokerResult(request, { status: "denied" }).catch(() => undefined);
  await consumePending(requestId);
  return { ok: true };
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === DESKTOP_SESSION_ALARM) void lockDesktopSessionWhenNeeded().catch(() => undefined);
  if (alarm.name === PASSWORD_CAPTURE_EXPIRY_ALARM) {
    void withLivePasswordCaptureQueue(() => undefined)
      .then(clearStalePasswordCaptureNotifications)
      .then(clearExpiredPasswordCaptureFailureNotices)
      .then(schedulePasswordCaptureExpiry)
      .then(isVaultLocked)
      .then(updateBadge)
      .catch(() => undefined);
  }
  if (alarm.name === POLL_ALARM) {
    // A newer Key-Vault setup may have replaced this unpacked extension's files (self-reload.js).
    void reloadIfFilesReplaced().catch(() => undefined);
    void withLivePasswordCaptureQueue(() => undefined).then(clearStalePasswordCaptureNotifications).catch(() => undefined);
    void bootstrapBrokerToken().catch(() => undefined);
    void pollBroker().catch(async () => {
      await chrome.action.setBadgeText({ text: "!" });
      await chrome.action.setTitle({ title: errorMessage("BROKER_UNAVAILABLE") });
    }).catch(() => undefined);
    void pollAppHandoffs().catch(() => undefined);
    // A connection request lives for 5 minutes, so this alarm interval is enough to reach a person.
    void pollPairings().catch(() => undefined);
    // Promote / rollback / 24 h-unresolved are read back here, not pushed to us.
    void pollRotations().catch(() => undefined);
  }
});

chrome.commands.onCommand.addListener((command) => {
  if (command === "autotype") void runAutoTypeCommand().catch(() => undefined);
});

async function registerPasswordCaptureSession(request, sender) {
  const invalid = { ok: false, error: "INVALID_CAPTURE_SESSION" };
  const ownerTabId = sender.tab?.id;
  const ownerDocumentId = sender.documentId;
  if (!Number.isSafeInteger(ownerTabId) || ownerTabId < 0 || typeof ownerDocumentId !== "string" || !ownerDocumentId || ownerDocumentId.length > 256 ||
    typeof request.id !== "string" || !request.id.length || request.id.length > 128 ||
    typeof request.publicKey !== "string" || !/^[A-Za-z0-9_-]{87}$/u.test(request.publicKey) ||
    typeof request.vaultBinding !== "string" || !/^[A-Za-z0-9_-]{43}$/u.test(request.vaultBinding)) return invalid;
  try {
    const raw = atob(request.publicKey.replace(/-/gu, "+").replace(/_/gu, "/"));
    if (btoa(raw).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "") !== request.publicKey) return invalid;
    await crypto.subtle.importKey("raw", Uint8Array.from(raw, char => char.charCodeAt(0)),
      { name: "ECDH", namedCurve: "P-256" }, false, []);
  } catch {
    return invalid;
  }
  await ensurePasswordCaptureBufferReady();
  const result = await navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    const stored = await chrome.storage.session.get([SESSION_KEY, PASSWORD_CAPTURE_SESSION_KEY,
      PASSWORD_CAPTURE_QUEUE_KEY, PASSWORD_CAPTURE_LOCKED_QUEUE_KEY, PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]);
    const expiresAt = stored[SESSION_KEY]?.expiresAt;
    const now = Date.now();
    if (!Number.isFinite(expiresAt) || expiresAt <= now) return { ok: false, error: "VAULT_SESSION_EXPIRED" };
    const previous = stored[PASSWORD_CAPTURE_SESSION_KEY];
    const previousLive = Number.isFinite(previous?.expiresAt) && previous.expiresAt > now;
    const renewal = previousLive && previous.id === request.id && previous.publicKey === request.publicKey &&
      previous.vaultBinding === request.vaultBinding && previous.ownerTabId === ownerTabId && previous.ownerDocumentId === ownerDocumentId;
    const sameOwner = previous?.ownerTabId === ownerTabId && previous?.ownerDocumentId === ownerDocumentId &&
      previous?.ownerOrigin === sender.origin;
    if (previousLive && !renewal && !sameOwner) {
      return { ok: false, error: "CAPTURE_SESSION_BUSY" };
    }
    const owner = { ownerTabId, ownerDocumentId, ownerOrigin: sender.origin };
    const nextCaptureSession = { id: request.id, publicKey: request.publicKey, vaultBinding: request.vaultBinding, expiresAt, ...owner };
    const update = {
      [PASSWORD_CAPTURE_SESSION_KEY]: nextCaptureSession,
      [PASSWORD_CAPTURE_LAST_OWNER_KEY]: owner,
    };
    const queue = Array.isArray(stored[PASSWORD_CAPTURE_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_QUEUE_KEY] : [];
    const lockedQueue = Array.isArray(stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY] : [];
    const activeQueueAfter = renewal ? queue.filter(item => item?.sessionId === request.id &&
      Number.isFinite(item.expiresAt) && item.expiresAt > now) : [];
    const promoted = [];
    const retainedLocked = [];
    const allowedOrigins = new Set(await passwordCaptureOrigins());
    for (const locked of lockedQueue) {
      const lockedOrigin = exactHttpsOrigin(locked?.origin);
      if (!passwordCaptureBufferKey || !lockedOrigin || lockedOrigin !== locked.origin || !allowedOrigins.has(lockedOrigin) ||
        !Number.isFinite(locked.expiresAt) || locked.expiresAt <= now ||
        !(await chrome.permissions.contains({ origins: [`${lockedOrigin}/*`] }))) continue;
      const sourceTab = await chrome.tabs.get(locked.tabId).catch(() => null);
      if (captureTabOrigin(sourceTab?.pendingUrl || sourceTab?.url) !== locked.origin) continue;
      if (locked.vaultBinding !== request.vaultBinding) {
        retainedLocked.push(locked);
        continue;
      }
      let candidate;
      try {
        candidate = await decryptLockedPasswordCapture(locked, passwordCaptureBufferKey, now);
      } catch { /* discard an invalid or expired volatile candidate */ }
      if (!candidate) continue;
      candidate.expiresAt = Math.min(candidate.expiresAt, expiresAt);
      if (candidate.expiresAt <= now || hasPasswordCaptureQueueCandidate(activeQueueAfter, candidate.id, request.id, now)) continue;
      try {
        promoted.push(await encryptPasswordCaptureEnvelope(candidate, request.publicKey, request.id));
      } catch {
        retainedLocked.push(locked);
      }
    }
    const nextQueue = [...activeQueueAfter, ...promoted];
    const lossNotices = collectPasswordCaptureQueueLossNotices(stored[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY],
      queue, nextQueue, previous ? [previous] : [], [nextCaptureSession], lockedQueue, retainedLocked);
    update[PASSWORD_CAPTURE_QUEUE_KEY] = nextQueue;
    update[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY] = retainedLocked;
    update[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY] = lossNotices;
    await chrome.storage.session.set(update);
    await chrome.storage.local.set({ [PASSWORD_CAPTURE_VAULT_BINDING_KEY]: request.vaultBinding });
    return { ok: true, expiresAt };
  });
  if (result.ok) await syncPasswordCaptureConsent(await passwordCaptureOrigins(), true);
  return result;
}

function captureTabOrigin(url) {
  if (typeof url !== "string") return null;
  try {
    const page = new URL(url);
    return page.protocol === "https:" && !page.username && !page.password ? page.origin : null;
  } catch { return null; }
}

function expirePasswordCaptureTab(tabId, url, replacingDocument) {
  const observedOrigin = captureTabOrigin(url);
  passwordCaptureFailureNoticeMemory.discardTabAtOrigin(tabId, observedOrigin);
  passwordCaptureOriginInvalidationMemory.invalidateTabLeavingOrigin(tabId, observedOrigin);
  return persistPasswordCaptureOriginInvalidationMarkers().catch(() => undefined)
    .then(() => ensurePasswordCaptureBufferReady())
    .then(() => navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    const stored = await chrome.storage.session.get([PASSWORD_CAPTURE_QUEUE_KEY, PASSWORD_CAPTURE_SESSION_KEY,
      PASSWORD_CAPTURE_LOCKED_QUEUE_KEY, PASSWORD_CAPTURE_LAST_OWNER_KEY, PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY,
      PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]);
    const queue = Array.isArray(stored[PASSWORD_CAPTURE_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_QUEUE_KEY] : [];
    const owner = stored[PASSWORD_CAPTURE_SESSION_KEY];
    const lockedQueue = Array.isArray(stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY] : [];
    const lastOwner = stored[PASSWORD_CAPTURE_LAST_OWNER_KEY];
    const origin = observedOrigin;
    const appOrigin = normalizeAppOrigin(url);
    const failureNotices = Array.isArray(stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY])
      ? stored[PASSWORD_CAPTURE_FAILURE_NOTICES_KEY] : [];
    passwordCaptureOriginInvalidationMemory.invalidateTabLeavingOrigin(tabId, origin,
      [...queue, ...lockedQueue, ...failureNotices]);
    const invalidatedForTab = passwordCaptureOriginInvalidationMemory.invalidatedItemsForTab(tabId);
    await persistPasswordCaptureOriginInvalidationMarkers().catch(() => undefined);
    const remainingFailureNotices = discardPasswordCaptureFailureNoticesForTabAtOrigin(failureNotices, tabId, origin);
    const remainingLocked = lockedQueue.filter(item => item?.tabId !== tabId || (Boolean(origin) && item.origin === origin));
    const ownerLeaving = owner?.ownerTabId === tabId && (replacingDocument || appOrigin !== owner.ownerOrigin);
    const lastOwnerLeaving = lastOwner?.ownerTabId === tabId && (replacingDocument || appOrigin !== lastOwner.ownerOrigin);
    const remaining = queue.filter(item => item?.tabId !== tabId || (origin && item.origin === origin));
    const hasItems = queue.some(item => item?.tabId === tabId);
    const hasLockedItems = lockedQueue.some(item => item?.tabId === tabId);
    if (!hasItems && !hasLockedItems && owner?.ownerTabId !== tabId) {
      if (lastOwnerLeaving) await chrome.storage.session.remove(PASSWORD_CAPTURE_LAST_OWNER_KEY);
      if (remainingFailureNotices.length !== failureNotices.length) {
        await chrome.storage.session.set({ [PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]: remainingFailureNotices });
      }
      await removePasswordCaptureOriginInvalidationMarkers(invalidatedForTab);
      return;
    }
    const activeAfter = ownerLeaving ? [] : remaining;
    const ownerAfter = ownerLeaving ? [] : owner ? [owner] : [];
    const lossNotices = collectPasswordCaptureQueueLossNotices(stored[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY],
      queue, activeAfter, owner ? [owner] : [], ownerAfter, lockedQueue, remainingLocked);
    await chrome.storage.session.set({ [PASSWORD_CAPTURE_QUEUE_KEY]: activeAfter,
      [PASSWORD_CAPTURE_SESSION_KEY]: ownerLeaving ? null : owner ?? null,
      [PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]: remainingLocked,
      [PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]: lossNotices,
      [PASSWORD_CAPTURE_FAILURE_NOTICES_KEY]: remainingFailureNotices });
    await removePasswordCaptureOriginInvalidationMarkers(invalidatedForTab);
    if (ownerLeaving || lastOwnerLeaving) {
      await chrome.storage.session.remove(PASSWORD_CAPTURE_LAST_OWNER_KEY);
    }
  }));
}

chrome.tabs.onRemoved.addListener(tabId => {
  passwordCaptureFailureNoticeMemory.discardTab(tabId);
  invalidatePendingPasswordCaptureFailureNoticeContexts(tabId, null);
  return expirePasswordCaptureTab(tabId, null, true).catch(() => undefined);
});
chrome.tabs.onUpdated.addListener((tabId, changes, tab) => {
  if (changes.url || changes.status === "complete" || changes.status === "loading") {
    const observedUrl = [changes.url, tab.pendingUrl, tab.url].find(value => typeof value === "string" && value.length > 0);
    // Without tabs permission or a matching host permission, Chrome can omit the URL from the
    // completed update. An unknown URL is not evidence that this tab changed origin.
    if (changes.status === "complete" && !observedUrl) return;
    invalidatePendingPasswordCaptureFailureNoticeContexts(tabId, captureTabOrigin(observedUrl));
    if (changes.status === "complete") {
      const origin = captureTabOrigin(observedUrl);
      if (origin) void passwordCaptureOrigins().then(origins =>
        origins.includes(origin) ? syncPasswordCaptureConsent([origin], true) : undefined).catch(() => undefined);
    }
    return expirePasswordCaptureTab(tabId, observedUrl ?? null, changes.status === "loading").catch(() => undefined);
  }
});

async function withLivePasswordCaptureQueue(visit) {
  await ensurePasswordCaptureBufferReady();
  return navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
    const stored = await chrome.storage.session.get([SESSION_KEY, PASSWORD_CAPTURE_SESSION_KEY,
      PASSWORD_CAPTURE_QUEUE_KEY, PASSWORD_CAPTURE_LOCKED_QUEUE_KEY, PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]);
    const live = stored[SESSION_KEY];
    const session = stored[PASSWORD_CAPTURE_SESSION_KEY];
    const queue = Array.isArray(stored[PASSWORD_CAPTURE_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_QUEUE_KEY] : [];
    const now = Date.now();
    const lockedQueue = Array.isArray(stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY] : [];
    if (!await restorePasswordCaptureOriginInvalidationMarkers([...queue, ...lockedQueue])) return visit(null, [], []);
    const invalidatedQueueItems = [...queue, ...lockedQueue]
      .filter(item => passwordCaptureOriginInvalidationMemory.isInvalidated(item?.id, now));
    const configuredOrigins = new Set(await passwordCaptureOrigins());
    const validOrigins = new Set(lockedQueue.filter(item => !passwordCaptureOriginInvalidationMemory.isInvalidated(item?.id, now))
      .map(item => exactHttpsOrigin(item?.origin))
      .filter(origin => origin && configuredOrigins.has(origin)));
    const permittedOrigins = new Set((await Promise.all([...validOrigins].map(async origin =>
      await chrome.permissions.contains({ origins: [`${origin}/*`] }) ? origin : null))).filter(Boolean));
    const candidateTabIds = new Set(lockedQueue.filter(item => !passwordCaptureOriginInvalidationMemory.isInvalidated(item?.id, now) &&
      Number.isSafeInteger(item?.tabId) && item.tabId >= 0 &&
      permittedOrigins.has(item.origin)).map(item => item.tabId));
    const candidateLocations = new Map(await Promise.all([...candidateTabIds].map(async id => {
      const tab = await chrome.tabs.get(id).catch(() => null);
      return [id, captureTabOrigin(tab?.pendingUrl || tab?.url)];
    })));
    const liveLockedQueue = passwordCaptureBufferKey ? lockedQueue.filter(item =>
      !passwordCaptureOriginInvalidationMemory.isInvalidated(item?.id, now) &&
      permittedOrigins.has(item?.origin) && candidateLocations.get(item.tabId) === item.origin &&
      Number.isFinite(item.expiresAt) && item.expiresAt > now && typeof item.id === "string") : [];
    const lockedQueuePruned = liveLockedQueue.length !== lockedQueue.length;
    const keyOwner = Number.isSafeInteger(session?.ownerTabId) && session.ownerTabId >= 0 &&
      typeof session.ownerDocumentId === "string" && session.ownerDocumentId.length > 0 &&
      await chrome.tabs.get(session.ownerTabId).catch(() => null);
    if (!keyOwner || !Number.isFinite(live?.expiresAt) || live.expiresAt <= now || !Number.isFinite(session?.expiresAt) ||
      session.expiresAt <= now || session.expiresAt > live.expiresAt) {
      if (session || queue.length || lockedQueuePruned) {
        const lossNotices = collectPasswordCaptureQueueLossNotices(stored[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY],
          queue, [], session ? [session] : [], [], lockedQueue, liveLockedQueue);
        await chrome.storage.session.set({ [PASSWORD_CAPTURE_QUEUE_KEY]: [],
          [PASSWORD_CAPTURE_SESSION_KEY]: null, [PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]: liveLockedQueue,
          [PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]: lossNotices });
        await removePasswordCaptureOriginInvalidationMarkers(invalidatedQueueItems);
      }
      return visit(null, [], liveLockedQueue);
    }
    let survivors = [];
    if (queue.length) {
      const configured = new Set(await passwordCaptureOrigins());
      const eligibleQueue = queue.filter(item => !passwordCaptureOriginInvalidationMemory.isInvalidated(item?.id, now));
      const origins = new Set(eligibleQueue.map(item => item?.origin).filter(origin => configured.has(origin)));
      const permitted = new Set(await Promise.all([...origins].map(async origin =>
        await chrome.permissions.contains({ origins: [origin + "/*"] }) ? origin : null)));
      const tabIds = new Set(eligibleQueue.filter(item => permitted.has(item?.origin) && Number.isSafeInteger(item.tabId) &&
        item.tabId >= 0 && typeof item.documentId === "string" && item.documentId.length > 0 && item.documentId.length <= 256)
        .map(item => item.tabId));
      const locations = new Map(await Promise.all([...tabIds].map(async id => {
        const tab = await chrome.tabs.get(id).catch(() => null);
        return [id, captureTabOrigin(tab?.pendingUrl || tab?.url)];
      })));
      const checkedAt = Date.now();
      survivors = eligibleQueue.filter(item => permitted.has(item?.origin) && locations.get(item.tabId) === item.origin &&
        typeof item.documentId === "string" && item.documentId.length > 0 && item.documentId.length <= 256 &&
        passwordCaptureReviewMetadata(item, session, checkedAt));
    }
    if (lockedQueuePruned || survivors.length !== queue.length) {
      const lossNotices = collectPasswordCaptureQueueLossNotices(stored[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY],
        queue, survivors, [session], [session], lockedQueue, liveLockedQueue);
      await chrome.storage.session.set({ [PASSWORD_CAPTURE_QUEUE_KEY]: survivors,
        [PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]: liveLockedQueue,
        [PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]: lossNotices });
      await removePasswordCaptureOriginInvalidationMarkers(invalidatedQueueItems);
    }
    return visit(session, survivors, liveLockedQueue);
  });
}

async function reviewPasswordCapture(request, sender) {
  const listing = request.type === "KV_PASSWORD_CAPTURE_LIST";
  const lossNotice = request.type === "KV_PASSWORD_CAPTURE_LOSS_NOTICE";
  const denied = listing || lossNotice ? { ok: false, error: "CAPTURE_NOT_AVAILABLE" } : { ok: false, error: "CAPTURE_NOT_SELECTED" };
  return withLivePasswordCaptureQueue(async (session, available) => {
    if (!session) return listing || lossNotice ? { ok: false, error: "CAPTURE_SESSION_LOST" } : denied;
    if (session.ownerTabId !== sender.tab?.id || session.ownerDocumentId !== sender.documentId || session.ownerOrigin !== sender.origin) {
      return listing || lossNotice ? { ok: false, error: "CAPTURE_SESSION_BUSY" } : denied;
    }
    if (request.sessionId !== session.id) return listing || lossNotice ? { ok: false, error: "CAPTURE_SESSION_LOST" } : denied;
    const now = Date.now();
    if (request.type === "KV_PASSWORD_CAPTURE_LOSS_NOTICE") {
      if (request.vaultBinding !== session.vaultBinding) return { ok: true, notice: null };
      const stored = await chrome.storage.session.get(PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY);
      return { ok: true, notice: readPasswordCaptureLossNotice(stored[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY], session.vaultBinding) };
    }
    if (request.type === "KV_PASSWORD_CAPTURE_LOSS_ACK") {
      if (request.vaultBinding !== session.vaultBinding || typeof request.noticeId !== "string" || request.noticeId.length > 128) {
        return { ok: true, acknowledged: false };
      }
      const stored = await chrome.storage.session.get(PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY);
      const current = readPasswordCaptureLossNotice(stored[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY], session.vaultBinding);
      const updated = acknowledgePasswordCaptureLossNotice(stored[PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY], session.vaultBinding, request.noticeId);
      if (current?.id === request.noticeId) {
        await chrome.storage.session.set({ [PASSWORD_CAPTURE_RESTART_LOSS_NOTICES_KEY]: updated });
        return { ok: true, acknowledged: true };
      }
      return { ok: true, acknowledged: false };
    }
    if (request.type === "KV_PASSWORD_CAPTURE_ACK") {
      if (!Array.isArray(request.ids) || request.ids.length !== 1) return denied;
      const [id] = request.ids;
      if (typeof id !== "string" || !id || id.length > 128) return denied;
      const matching = available.filter(item => item.id === id);
      if (!matching.length) return { ok: true };
      if (matching.length !== 1 || !mayDeliverPasswordCapture(matching[0], session, matching[0].reviewSelection, now)) return denied;
      const item = matching[0];
      const stored = await chrome.storage.session.get(PASSWORD_CAPTURE_LOCKED_QUEUE_KEY);
      const lockedQueue = Array.isArray(stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY] : [];
      const remaining = available.filter(candidate => candidate.id !== id);
      const remainingLocked = lockedQueue.filter(candidate => candidate.id !== id);
      await chrome.storage.session.set({
        [PASSWORD_CAPTURE_QUEUE_KEY]: remaining,
        [PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]: remainingLocked,
      });
      await clearPasswordCaptureNotification(item.tabId, item.id);
      await clearPasswordCaptureLimitNotificationsIfAvailable();
      return { ok: true };
    }
    if (request.type === "KV_PASSWORD_CAPTURE_DISCARD") {
      if (typeof request.id !== "string" || !request.id || request.id.length > 128 ||
        typeof request.origin !== "string") return denied;
      const matching = available.filter(item => item.id === request.id);
      if (matching.length > 1) return denied;
      if (!matching.length) return { ok: true };
      const item = matching[0];
      if (request.origin !== item.origin || !mayDeliverPasswordCapture(item, session, item.reviewSelection, now)) return denied;
      const stored = await chrome.storage.session.get(PASSWORD_CAPTURE_LOCKED_QUEUE_KEY);
      const lockedQueue = Array.isArray(stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]) ? stored[PASSWORD_CAPTURE_LOCKED_QUEUE_KEY] : [];
      const remaining = available.filter(candidate => candidate.id !== item.id);
      const remainingLocked = lockedQueue.filter(candidate => candidate.id !== item.id);
      await chrome.storage.session.set({
        [PASSWORD_CAPTURE_QUEUE_KEY]: remaining,
        [PASSWORD_CAPTURE_LOCKED_QUEUE_KEY]: remainingLocked,
      });
      await clearPasswordCaptureNotification(item.tabId, item.id);
      await clearPasswordCaptureLimitNotificationsIfAvailable();
      return { ok: true };
    }
    if (listing) {
      return { ok: true, candidates: available.map(item => passwordCaptureReviewMetadata(item, session, now)).filter(Boolean) };
    }
    if (request.type !== "KV_PASSWORD_CAPTURE_OPEN") return denied;
    const item = available.find(candidate => candidate.id === request.id);
    if (!item || typeof request.origin !== "string" || request.origin !== item.origin) return denied;
    const selection = { candidateId: item.id, tabId: item.tabId, documentId: item.documentId, sessionId: session.id, selectedAt: now };
    const selected = { ...item, reviewSelection: selection };
    const envelope = selectedPasswordCapture(selected, session, request, now);
    if (!envelope) return denied;
    const updated = available.map(candidate => candidate.id === item.id ? selected : candidate);
    await chrome.storage.session.set({ [PASSWORD_CAPTURE_QUEUE_KEY]: updated });
    return { ok: true, envelope };
  });
}

// Reserve the order before origin validation or broker cleanup can yield.
// A pending refresh received before a lock must finish before the lock is acknowledged.
let vaultCommands = Promise.resolve();
const siteRotationTickets = new SiteRotationTickets();

async function siteRotationDelivery(request, sender) {
  const origin = request.origin;
  const url = new URL(origin);
  if (url.protocol !== 'https:' || url.origin !== origin || sender.origin === origin ||
      !['password', 'username'].includes(request.purpose) || !['change', 'login'].includes(request.mode) ||
      typeof request.rotationId !== 'string' || typeof request.entryId !== 'string') return { ok: false };
  const session = await getLiveSession();
  const candidates = session?.credentials?.filter(item => item.id === request.entryId && item.space === 'personal' &&
    item.urls[0] && new URL(item.urls[0]).origin === origin);
  if (!session?.sessionGeneration || candidates?.length !== 1) return { ok: false };
  // Match patterns do not distinguish ports. Check the complete origin after querying the browser.
  const tabs = (await chrome.tabs.query({ url: 'https://' + url.hostname + '/*' })).filter(tab =>
    tab.id !== sender.tab?.id && tab.url && new URL(tab.url).origin === origin);
  if (tabs.length !== 1) return { ok: false };
  const tab = tabs[0], document = await captureTopDocument(tab.id);
  if (new URL(document.url).origin !== origin) return { ok: false };
  const context = { origin, tabId: tab.id, documentId: document.documentId, rotationId: request.rotationId,
    entryId: request.entryId, purpose: request.purpose, mode: request.mode, generation: session.sessionGeneration };
  if (request.type === 'KV_SITE_ROTATION_PREPARE') return { ok: true, ticket: siteRotationTickets.issue(context) };
  const deadline = siteRotationTickets.current?.expiresAt;
  if (!siteRotationTickets.consume(request.ticket, context) || typeof request.next !== 'string' ||
      request.next.length === 0 || request.next.length > 128 || candidates[0][request.purpose] !== request.previous) return { ok: false };
  await chrome.windows.update(tab.windowId, { focused: true });
  await chrome.tabs.update(tab.id, { active: true });
  return navigator.locks.request(SESSION_LIFECYCLE_LOCK, async () => {
    const live = (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
    if (!isLiveVaultSession(live) || !isSameVaultSession(live, session)) return { ok: false };
    const [current] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (current?.id !== tab.id || Date.now() >= deadline) return { ok: false };
    const [result] = await chrome.scripting.executeScript({ target: { tabId: tab.id, documentIds: [document.documentId] },
      // Only a password change carries the vault's current password, for the site's "current password" box.
      func: fillSiteRotation, args: [origin, request.purpose, request.mode, request.next, deadline,
        request.mode === 'change' && request.purpose === 'password' ? candidates[0].password : ''] });
    return { ok: result?.result === true };
  });
}

// The device fill key lives in IndexedDB as a non-extractable CryptoKey: the extension can use it, nothing can
// read it out. One key per browser profile; the PWA registers its public half for this device on unlock.
const FILL_KEY_DB = "kv-use-only";
function fillKeyStore(mode) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(FILL_KEY_DB, 1);
    open.onupgradeneeded = () => open.result.createObjectStore("keys");
    open.onerror = () => reject(open.error);
    open.onsuccess = () => resolve(open.result.transaction("keys", mode).objectStore("keys"));
  });
}
function idbRequest(request) {
  return new Promise((resolve, reject) => { request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error); });
}
async function loadFillKey() {
  return navigator.locks.request("kv-use-only-fill-key", async () => {
    const existing = await idbRequest((await fillKeyStore("readonly")).get("device"));
    if (existing?.privateKey && typeof existing.deviceFillKeyId === "string") return existing;
    const created = await generateFillKeyPair();
    await idbRequest((await fillKeyStore("readwrite")).put(created, "device"));
    return created;
  });
}

async function storedUseOnlyItems() {
  return validateUseOnlyItems((await chrome.storage.session.get(USE_ONLY_ITEMS_KEY))[USE_ONLY_ITEMS_KEY]);
}

/** Opens one capsule for the active tab, only after a person pressed fill in the popup, and types it in. */
async function fillUseOnly(request) {
  const session = await getLiveSession();
  if (!session) return { ok: false, error: "LOCKED" };
  const tabId = Number(request.tabId);
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || tab.id !== tabId) return { ok: false, error: "TAB_CHANGED" };
  const captured = await captureTopDocument(tabId).catch(() => null);
  if (!captured || (typeof request.documentId === "string" && captured.documentId !== request.documentId)) {
    return { ok: false, error: "TAB_CHANGED" };
  }
  let origin;
  try { const url = new URL(captured.url); origin = url.protocol === "https:" ? url.origin : null; } catch { origin = null; }
  if (!origin) return { ok: false, error: "URL_NOT_ALLOWED" };
  const item = (await storedUseOnlyItems()).find((row) => row.catalog.entry_ref === request.entryRef);
  if (!item || !item.catalog.usable) return { ok: false, error: "SHARE_REVOKED" };
  if (!item.catalog.allowed_origins.includes(origin)) return { ok: false, error: "URL_MISMATCH" };
  const key = await loadFillKey();
  if (checkUseOnlyCapsule(item, key.deviceFillKeyId)) return { ok: false, error: "CAPSULE_NOT_READY" };
  let plain;
  try { plain = await openUseOnlyCapsuleWeb(item.capsule, key.privateKey, item.catalog.allowed_origins); }
  catch { return { ok: false, error: "CAPSULE_NOT_READY" }; }
  const structuredFields = plain.fields.filter((field) => field && typeof field === "object" &&
    typeof field.purpose === "string" && typeof field.value === "string" &&
    (field.label === undefined || typeof field.label === "string"));
  const isCard = structuredFields.some((field) => ["card-holder", "card-number", "card-expiry", "card-cvc"].includes(field.purpose));
  if (isCard) {
    await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["structured-fill.js", "content.js"] });
    const finalCapture = await captureTopDocument(tabId).catch(() => null);
    if (!finalCapture || finalCapture.documentId !== captured.documentId || finalCapture.url !== captured.url) {
      plain.fields.length = 0;
      return { ok: false, error: "TAB_CHANGED" };
    }
    const result = await chrome.tabs.sendMessage(tabId, {
      type: "KV_STRUCTURED_FILL", kind: "card", fields: structuredFields,
      includeSecurityCode: request.includeSecurityCode === true,
    }, { documentId: captured.documentId }).catch(() => ({ ok: false, error: "FORM_NOT_FOUND" }));
    plain.fields.length = 0;
    return {
      ok: Boolean(result?.ok),
      error: result?.error,
      requiresSecurityCode: Boolean(result?.ok && request.includeSecurityCode !== true && result.securityCodeAvailable),
    };
  }
  const username = plain.fields.find((field) => field.purpose === "username")?.value;
  const password = plain.fields.find((field) => field.purpose === "password")?.value;
  plain.fields.length = 0;
  if (typeof password !== "string") return { ok: false, error: "CAPSULE_NOT_READY" };
  await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["content.js"] });
  const finalCapture = await captureTopDocument(tabId).catch(() => null);
  if (!finalCapture || finalCapture.documentId !== captured.documentId || finalCapture.url !== captured.url) return { ok: false, error: "TAB_CHANGED" };
  const result = await chrome.tabs.sendMessage(tabId, { type: "KV_FILL_SELECTED", source: "use-only", username, password }, { documentId: captured.documentId })
    .catch(() => ({ ok: false, error: "FORM_NOT_FOUND" }));
  return { ok: Boolean(result?.ok), error: result?.error };
}

async function fillCredential(request) {
  const session = await getLiveSession();
  if (!session) return { ok: false, error: "LOCKED" };
  const tabId = Number(request.tabId);
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || tab.id !== tabId || typeof tab.windowId !== "number") return { ok: false, error: "TAB_CHANGED" };
  const captured = await captureTopDocument(tabId).catch(() => null);
  if (!captured || (typeof request.documentId === "string" && captured.documentId !== request.documentId)) {
    return { ok: false, error: "TAB_CHANGED" };
  }
  const pagePolicy = classifyAutofillUrl(captured.url);
  if (!pagePolicy.allowed) return { ok: false, error: "URL_NOT_ALLOWED" };
  if (pagePolicy.transport === "lan-http" && request.lanHttpConfirmed !== true) return { ok: false, error: "LAN_HTTP_CONFIRMATION_REQUIRED" };
  const credential = session.credentials.find(item => item.id === request.credentialId);
  if (!credential || credential.browserFill?.mode === "never" || credential.signInWith || credentialScore(credential, captured.url) <= 0) {
    return { ok: false, error: "URL_MISMATCH" };
  }
  await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["content.js"] });
  const finalCapture = await captureTopDocument(tabId).catch(() => null);
  if (!finalCapture || finalCapture.documentId !== captured.documentId || finalCapture.url !== captured.url) return { ok: false, error: "TAB_CHANGED" };
  const extraFilled = await fillExtraFields(tabId, captured.documentId, credential);
  const result = await chrome.tabs.sendMessage(tabId, {
    type: "KV_FILL_SELECTED", source: "manual", username: credential.username, password: credential.password,
  }, { documentId: captured.documentId });
  if (result?.ok || extraFilled > 0) await recordFillUse(credential.id);
  if (result?.ok && result.passwordFilled === false) return { ok: true, usernameOnly: true };
  if (result?.ok) await rememberFilledLogin(tabId, captured.documentId, captured.url, credential).catch(() => undefined);
  if (!result?.ok && extraFilled > 0 && result?.error === "PASSWORD_FIELD_NOT_FOUND") return { ok: true, extraFilled };
  return { ok: Boolean(result?.ok), error: result?.error };
}

chrome.runtime.onMessageExternal.addListener((request, sender, sendResponse) => {
  const handle = async () => {
    const settings = await getSettings();
    const configuredOrigin = normalizeAppOrigin(settings.appOrigin);
    const senderOrigin = normalizeAppOrigin(sender.url ?? sender.origin ?? "");
    if (!configuredOrigin || configuredOrigin !== senderOrigin) { sendResponse({ ok: false, error: "APP_ORIGIN_NOT_ALLOWED" }); return }
    if (request?.type === 'KV_SITE_ROTATION_PREPARE' || request?.type === 'KV_SITE_ROTATION_FILL') {
      if (sender.frameId !== 0 || sender.origin !== configuredOrigin) { sendResponse({ ok: false }); return }
      sendResponse(await siteRotationDelivery(request, sender)); return;
    }
    if (["KV_PASSWORD_CAPTURE_SESSION", "KV_PASSWORD_CAPTURE_LIST", "KV_PASSWORD_CAPTURE_LOSS_NOTICE", "KV_PASSWORD_CAPTURE_LOSS_ACK",
      "KV_PASSWORD_CAPTURE_OPEN", "KV_PASSWORD_CAPTURE_ACK", "KV_PASSWORD_CAPTURE_DISCARD"].includes(request?.type)) {
      if (sender.frameId !== 0 || sender.origin !== configuredOrigin) {
        sendResponse({ ok: false, error: "APP_ORIGIN_NOT_ALLOWED" }); return;
      }
      if (request.type === "KV_PASSWORD_CAPTURE_SESSION") sendResponse(await registerPasswordCaptureSession(request, sender));
      else sendResponse(await reviewPasswordCapture(request, sender));
      return;
    }
    if (request?.type === "KV_LOCK") {
      siteRotationTickets.clear();
      const storedSession = (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
      const session = isLiveVaultSession(storedSession) ? storedSession : null;
      await failAiPendingRequests("LOCKED");
      await clearBrokerState(session, true);
      await navigator.locks.request(SESSION_LIFECYCLE_LOCK, async () => {
        const latest = (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
        if (session ? !isSameVaultSession(latest, session) : isLiveVaultSession(latest)) return;
        await chrome.storage.session.remove([SESSION_KEY, AUTO_TYPE_NOTICE_KEY, AUTO_TYPE_SUBMIT_KEY, EXECUTIONS_KEY, USE_ONLY_ITEMS_KEY]);
        await clearPasswordCaptureState();
      });
      await updateBadge(true);
      sendResponse({ ok: true }); return;
    }
    if (request?.type === "KV_MY_NUMBER_CARD_DEVICE") {
      if (sender.frameId !== 0 || sender.origin !== configuredOrigin) { sendResponse({ ok: false, error: "APP_ORIGIN_NOT_ALLOWED" }); return }
      const answer = await chrome.runtime.sendNativeMessage(NATIVE_FILL_HOST, {
        type: "my_number_card.device", request: request.request,
      }).catch(() => null);
      sendResponse(answer ?? { ok: false, error: "UNSUPPORTED" });
      return;
    }
    if (request?.type === "KV_MY_NUMBER_CARD") {
      // The web vault reads the My Number card through the native host and key-vault-desktop.exe (fill-host.ts myNumberCardRequestLine).
      if (sender.frameId !== 0 || sender.origin !== configuredOrigin) { sendResponse({ ok: false, error: "APP_ORIGIN_NOT_ALLOWED" }); return }
      const nativeRequest = request.op === "sign"
        ? { type: "my_number_card.sign", message: request.message, pin: request.pin }
        : { type: "my_number_card.certificate" };
      const answer = await chrome.runtime.sendNativeMessage(NATIVE_FILL_HOST, nativeRequest).catch(() => null);
      if (!answer || typeof answer !== "object") { sendResponse({ ok: false, error: "UNSUPPORTED" }); return }
      if (answer.ok === true) sendResponse({ ok: true, certificate: answer.certificate, ...(typeof answer.signature === "string" ? { signature: answer.signature } : {}) });
      else sendResponse({ ok: false, error: typeof answer.error === "string" ? answer.error : "CARD_ERROR:HOST" });
      return;
    }
    if (request?.type === "KV_USE_ONLY_FILL_KEY_PUBLIC") {
      const key = await loadFillKey();
      sendResponse({ ok: true, device_fill_key_id: key.deviceFillKeyId, public_key_base64url: key.publicKeyBase64url }); return;
    }
    if (request?.type === "KV_USE_ONLY_OPEN_CATALOG") {
      if (sender.frameId !== 0 || sender.origin !== configuredOrigin || !Array.isArray(request.rows) || request.rows.length > 500) {
        sendResponse({ ok: false, error: "INVALID_REQUEST" }); return;
      }
      const key = await loadFillKey();
      const rows = await Promise.all(request.rows.map(async (row) => {
        if (row?.context?.device_fill_key_id !== key.deviceFillKeyId) return null;
        return openUseOnlyCatalogWeb(row.envelope, key.privateKey, row.context).catch(() => null);
      }));
      sendResponse({ ok: true, rows }); return;
    }
    if (request?.type === "KV_USE_ONLY_CATALOG") {
      const items = validateUseOnlyItems(request.catalog);
      await chrome.storage.session.set({ [USE_ONLY_ITEMS_KEY]: items });
      sendResponse({ ok: true, count: items.length }); return;
    }
    if (request?.type === "KV_MACRO_PROPOSALS") { sendResponse(request.consume ? { ok: false } : await listMacroProposals()); return }
    if (request?.type === "KV_MACRO_ACK") {
      const ids = new Set(Array.isArray(request.proposalIds) ? request.proposalIds : []);
      await navigator.locks.request(MACRO_QUEUE_LOCK, async () => {
        const { proposals } = await listMacroProposals();
        await chrome.storage.local.set({ [MACRO_PROPOSALS_KEY]: proposals.filter(item => !ids.has(item.proposalId)) });
      });
      sendResponse({ ok: true }); return;
    }
    // The PWA owns the encrypted vault, so it is the only place a pending password can be persisted and
    // later promoted or discarded. It reads the records here and acknowledges what it wrote.
    if (request?.type === "KV_ROTATION_RECORDS") { sendResponse(request.receiptVersion === 1 ? await rotationRecords() : { ok: false }); return }
    if (request?.type === "KV_ROTATION_ACK") { sendResponse(await ackRotationRecords(request.records)); return }
    if (request?.type === "KV_FILL_USES") { sendResponse(await takeFillUses()); return }
    // The vault is the only writer, so the extension only *proposes* grants (from one human tick)
    // and hands over the delivery log until the PWA confirms the saved IDs.
    if (request?.type === "KV_APP_GRANT_RECORDS") { sendResponse(request.consume ? { ok: false } : await grantRecords()); return }
    if (request?.type === "KV_APP_GRANT_ACK") { sendResponse(await handoff.ackGrantRecords(request)); return }
    // Listing and revoking paired apps. The broker owns the ledger, not the vault, because whether a token is alive is
    // the broker's state and not vault data to be synced. The app reads and writes it through here.
    if (request?.type === "KV_APP_PAIRED_LIST") { sendResponse(await listPairedApps()); return }
    if (request?.type === "KV_APP_PAIRED_REVOKE") { sendResponse(await revokePairedApp(String(request.appId ?? ""))); return }
    if (request?.type !== "KV_SYNC_SESSION" || !Array.isArray(request.credentials) ||
      (request.fillItems !== undefined && !Array.isArray(request.fillItems))) { sendResponse({ ok: false, error: "INVALID_REQUEST" }); return }
    if (request.credentials.length > MAX_CREDENTIALS || (request.fillItems?.length ?? 0) > MAX_FILL_ITEMS) { sendResponse({ ok: false, error: "TOO_MANY_CREDENTIALS" }); return }
    const credentials = request.credentials.map(validateCredential);
    if (credentials.some((item) => item === null)) { sendResponse({ ok: false, error: "INVALID_CREDENTIAL" }); return }
    const fillItems = (request.fillItems ?? []).map(validateFillItem);
    if (fillItems.some((item) => item === null)) { sendResponse({ ok: false, error: "INVALID_CREDENTIAL" }); return }
    const requestedExpiry = Number(request.expiresAt);
    const expiresAt = Math.min(Number.isFinite(requestedExpiry) ? requestedExpiry : Date.now() + MAX_SESSION_MS, Date.now() + MAX_SESSION_MS);
    const previousSession = await getLiveSession();
    if (previousSession) await clearBrokerState(previousSession, true);
    // The app grants ride along with the decrypted session. They carry no secret, but they only
    // exist while the vault is open - which is exactly what makes "unlocking = approval" hold.
    let session = { credentials, fillItems, expiresAt, appGrants: validateAppGrants(request.appGrants), sessionGeneration: crypto.randomUUID() };
    await storeNewVaultSession(session);
    sendResponse({ ok: true, expiresAt, aiBrokerRegistered: false });
  };
  const reportFailure = () => sendResponse({ ok: false, error: "INTERNAL_ERROR" });
  if (request?.type === "KV_SYNC_SESSION" || request?.type === "KV_LOCK") {
    vaultCommands = vaultCommands.then(handle).catch(reportFailure);
  } else {
    void handle().catch(reportFailure);
  }
  return true;
});

chrome.notifications.onClicked.addListener(notificationId => {
  if (notificationId.startsWith(PASSWORD_CAPTURE_LIMIT_NOTIFICATION_PREFIX) ||
    notificationId.startsWith(PASSWORD_CAPTURE_CONNECT_NOTIFICATION_PREFIX) ||
    notificationId.startsWith(PASSWORD_CAPTURE_FAILED_NOTIFICATION_PREFIX)) {
    if (notificationId.startsWith(PASSWORD_CAPTURE_CONNECT_NOTIFICATION_PREFIX) ||
      notificationId.startsWith(PASSWORD_CAPTURE_FAILED_NOTIFICATION_PREFIX)) {
      void chrome.notifications.clear(notificationId).catch(() => undefined);
    }
    void openPasswordCaptureVault().catch(() => undefined);
    return;
  }
  const match = /^key-vault-password-capture-(\d+)-([A-Za-z0-9-]{1,128})$/u.exec(notificationId);
  if (!match) return;
  const tabId = Number(match[1]);
  const candidateId = match[2];
  void (async () => {
    const shouldOpenVault = await navigator.locks.request(PASSWORD_CAPTURE_STATE_LOCK, async () => {
      const pending = await hasPendingPasswordCaptureForTab(tabId, candidateId);
      await clearPasswordCaptureNotification(tabId, candidateId);
      return pending;
    });
    if (!shouldOpenVault) return;
    try {
      if (await openPasswordCaptureVault()) return;
    } catch { /* Keep the candidate notice available when opening the vault fails. */ }
    await announcePasswordCaptureCandidate(tabId, candidateId).catch(() => undefined);
  })().catch(() => undefined);
});

// ---- TOTP after fill (totp-after-fill.js, totp-after-fill-content.js) ----
// Only "credential X was filled on origin O in tab T" is kept, in storage.session, for TOTP_AFTER_FILL_TTL_MS.
// The code is generated again for each request and is never stored.
let totpAfterFillQueue = Promise.resolve();
function updateTotpAfterFill(change) {
  const operation = totpAfterFillQueue.then(async () => {
    const stored = await chrome.storage.session.get(TOTP_AFTER_FILL_STORE);
    const now = Date.now();
    const next = change(pruneTotpAfterFill(stored[TOTP_AFTER_FILL_STORE], now), now);
    await chrome.storage.session.set({ [TOTP_AFTER_FILL_STORE]: next.state });
    return next.result;
  });
  totpAfterFillQueue = operation.then(() => undefined, () => undefined);
  return operation;
}

// Called after a login was filled into a captured top document. Pages other than HTTPS are not remembered.
async function rememberFilledLogin(tabId, documentId, url, credential) {
  if (!credential?.totp) return;
  const stored = await chrome.storage.local.get(TOTP_AFTER_FILL_SETTINGS_STORE);
  const { copyCode } = normalizeTotpAfterFillSettings(stored[TOTP_AFTER_FILL_SETTINGS_STORE]);
  const remembered = await updateTotpAfterFill((state, now) => {
    const next = rememberTotpAfterFill(state, { tabId, url, credentialId: credential.id, copyCode }, now);
    return { state: next, result: Boolean(next[tabId]) };
  });
  if (remembered) await chrome.tabs.sendMessage(tabId, { type: "KV_TOTP_AFTER_FILL_READY" }, { documentId }).catch(() => undefined);
}

async function totpAfterFillForSender(sender) {
  if (sender.id !== chrome.runtime.id || !sender.tab || sender.frameId !== 0 || typeof sender.url !== "string") return null;
  const session = await getLiveSession();
  if (!session) return null;
  const stored = await chrome.storage.session.get(TOTP_AFTER_FILL_STORE);
  const tabId = sender.tab.id;
  const record = pendingTotpAfterFill(stored[TOTP_AFTER_FILL_STORE], { tabId, url: sender.url, frameId: sender.frameId }, Date.now());
  if (!record) return null;
  const credential = session.credentials.find((item) => item.id === record.credentialId);
  if (!credential?.totp || credentialScore(credential, sender.url) <= 0) return null;
  return { tabId, record, credential };
}

async function totpAfterFillStatus(sender) {
  const found = await totpAfterFillForSender(sender);
  if (!found) return null;
  const { record } = found;
  return { offer: true, copy: record.copyCode && !record.copied, expiresAt: record.expiresAt,
    clearAt: record.copied && !record.cleared ? record.clearAt : null };
}

async function totpAfterFillCode(request, sender) {
  const found = await totpAfterFillForSender(sender);
  if (!found) return { ok: false, error: "TOTP_NOT_CONFIGURED" };
  if (request.purpose === "copy") {
    // Copied at most once per remembered fill, and only when the person turned copying on.
    const clearAt = await updateTotpAfterFill((state, now) => {
      const record = state[found.tabId];
      if (!record || !record.copyCode || record.copied) return { state, result: null };
      const next = markTotpAfterFillCopied(state, found.tabId, now);
      return { state: next, result: next[found.tabId].clearAt };
    });
    if (clearAt === null) return { ok: false, error: "INVALID_REQUEST" };
    return { ok: true, code: (await generateTotpCode(found.credential.totp)).code, clearAt };
  }
  if (request.purpose !== "insert") return { ok: false, error: "INVALID_REQUEST" };
  return { ok: true, code: (await generateTotpCode(found.credential.totp)).code };
}

async function totpAfterFillCleared(sender) {
  const found = await totpAfterFillForSender(sender);
  if (!found) return { ok: false };
  await updateTotpAfterFill((state) => {
    const record = state[found.tabId];
    return { state: record ? { ...state, [found.tabId]: { ...record, cleared: true } } : state, result: null };
  });
  return { ok: true };
}

chrome.tabs.onRemoved.addListener((tabId) => {
  void updateTotpAfterFill((state) => ({ state: forgetTotpAfterFill(state, tabId), result: null })).catch(() => undefined);
});
// ---- end TOTP after fill ----

const popupOnlyMessages = new Set([
  "KV_RECORD_START", "KV_RECORD_STOP", "KV_RECORD_CANCEL", "KV_RECORD_STATUS", "KV_RECORD_SAVE", "KV_RECORD_OBSERVE",
  "KV_AUTOTYPE_NOTICE", "KV_AUTOTYPE_SUBMIT_PENDING", "KV_AUTOTYPE_SUBMIT_CONFIRM",
  "KV_APP_PAIRING_PENDING", "KV_APP_PAIRING_APPROVE", "KV_APP_PAIRING_DENY",
  "KV_APP_HANDOFF_PENDING", "KV_APP_HANDOFF_CONTEXT", "KV_APP_HANDOFF_APPROVE", "KV_APP_HANDOFF_DENY",
  "KV_AI_PENDING", "KV_AI_APPROVAL_CONTEXT", "KV_AI_APPROVE", "KV_AI_DENY", "KV_CANDIDATES",
]);

const optionsOnlyMessages = new Set([
  "KV_AI_PREPARE_SETTINGS_CHANGE", "KV_AI_SETTINGS_CHANGED",
  "KV_DESKTOP_CONNECT", "KV_DESKTOP_CONNECT_ANSWER",
]);

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  void (async () => {
    const page = popupOnlyMessages.has(request?.type) ? "popup.html"
      : optionsOnlyMessages.has(request?.type) ? "options.html" : null;
    if (page && (sender.id !== chrome.runtime.id || (page === "popup.html" && sender.tab) ||
        sender.url?.split(/[?#]/u, 1)[0] !== chrome.runtime.getURL(page))) {
      sendResponse({ ok: false, error: "INVALID_REQUEST" }); return;
    }
    if (request?.type === "KV_DESKTOP_CONNECT" || request?.type === "KV_DESKTOP_CONNECT_ANSWER" || request?.type === "KV_DESKTOP_STATUS") {
      const ownPage = sender.id === chrome.runtime.id && ["popup.html", "options.html"].some((name) => sender.url?.split(/[?#]/u, 1)[0] === chrome.runtime.getURL(name));
      sendResponse(ownPage ? await desktopConnectionMessage(request) : { ok: false, error: "INVALID_REQUEST" }); return;
    }
    if (request?.type === "KV_TOTP_AFTER_FILL_STATUS") { sendResponse(await totpAfterFillStatus(sender)); return }
    if (request?.type === "KV_TOTP_AFTER_FILL_CODE") { sendResponse(await totpAfterFillCode(request, sender)); return }
    if (request?.type === "KV_TOTP_AFTER_FILL_CLEARED") { sendResponse(await totpAfterFillCleared(sender)); return }
    if (request?.type === 'KV_PASSKEY_REQUEST') {
      let senderOrigin = '';
      try { senderOrigin = new URL(sender.url ?? sender.tab?.url ?? '').origin; } catch { /* invalid sender */ }
      const passkeyRequest = request.request;
      if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !senderOrigin || passkeyRequest?.origin !== senderOrigin ||
        !passkeyRpIdMatches(senderOrigin, passkeyRequest.rp_id) ||
        (passkeyRequest?.type !== 'passkey.create' && passkeyRequest?.type !== 'passkey.get')) {
        sendResponse({ status: 'fallback' }); return;
      }
      const result = await chrome.runtime.sendNativeMessage(NATIVE_FILL_HOST, passkeyRequest).catch(() => ({ status: 'fallback' }));
      sendResponse(result?.status === 'ok' ? result : { status: 'fallback' }); return;
    }
    if (request?.type === "KV_PASSWORD_CAPTURE_CONSENT_STATUS") {
      sendResponse(await passwordCaptureConsentForSender(sender)); return;
    }
    if (request?.type === "KV_PASSWORD_CAPTURE_FAILURE_NOTICE") {
      sendResponse(await readPasswordCaptureFailureNoticeForSender(sender)); return;
    }
    if (request?.type === "KV_PASSWORD_CAPTURE_FAILURE_NOTICE_ACK") {
      sendResponse(await acknowledgePasswordCaptureFailureNoticeForSender(request, sender)); return;
    }
    if (request?.type === "KV_PASSWORD_CAPTURE_NOTICE_SEEN") {
      if (sender.id !== chrome.runtime.id || sender.tab || !Number.isSafeInteger(request.tabId) || request.tabId < 0) {
        sendResponse({ ok: false }); return;
      }
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (activeTab?.id !== request.tabId) { sendResponse({ ok: false }); return; }
      if (!Array.isArray(request.candidateIds) || request.candidateIds.length > PASSWORD_CAPTURE_QUEUE_LIMIT ||
        request.candidateIds.some(id => typeof id !== "string" || !id || id.length > 128)) {
        sendResponse({ ok: false }); return;
      }
      const result = await withLivePasswordCaptureQueue(async (session, available, liveLocked) => {
        const visible = session ? available : liveLocked;
        const actualIds = visible.map(item => item.id).sort();
        const requestedIds = [...request.candidateIds].sort();
        if (actualIds.length !== requestedIds.length || actualIds.some((id, index) => id !== requestedIds[index])) return { ok: false };
        for (const candidateId of actualIds) {
          await clearPasswordCaptureNotification(request.tabId, candidateId);
        }
        return { ok: true };
      });
      sendResponse(result); return;
    }
    if (request?.type === "KV_PASSWORD_CAPTURE_PENDING_STATUS") {
      if (sender.id !== chrome.runtime.id || sender.tab) { sendResponse({ ok: false }); return; }
      const result = await withLivePasswordCaptureQueue(async (session, available, liveLocked) => ({
        ok: true,
        count: session ? available.length : liveLocked.length,
        candidateIds: (session ? available : liveLocked).map(item => item.id),
        appConfigured: Boolean(normalizeAppOrigin((await getSettings()).appOrigin)),
      }));
      sendResponse(result); return;
    }
    if (request?.type === "KV_PASSWORD_CAPTURE_OPEN_VAULT") {
      if (sender.id !== chrome.runtime.id || sender.tab) { sendResponse({ ok: false }); return; }
      sendResponse({ ok: await openPasswordCaptureVault() }); return;
    }
    if (request?.type === "KV_PASSWORD_CAPTURE_STATUS" || request?.type === "KV_PASSWORD_CAPTURE_ENABLE") {
      if (sender.id !== chrome.runtime.id || sender.tab) { sendResponse({ ok: false, error: "INVALID_REQUEST" }); return; }
      if (request.type === "KV_PASSWORD_CAPTURE_STATUS") {
        const origin = exactHttpsOrigin(request.origin);
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!origin || tab?.id !== request.tabId || captureTabOrigin(tab.pendingUrl || tab.url) !== origin) {
          sendResponse({ ok: false, error: "TAB_CHANGED" }); return;
        }
        const origins = await passwordCaptureOrigins();
        const enabled = origins.includes(origin) && await chrome.permissions.contains({ origins: [`${origin}/*`] });
        sendResponse({ ok: true, enabled }); return;
      }
      sendResponse(await setPasswordCaptureOrigin(request.tabId, request.origin, request.enabled === true)); return;
    }
    if (request?.type === "KV_PASSWORD_CAPTURE_CANDIDATE") {
      const failureNoticeContext = trackPasswordCaptureFailureNoticeContext(sender);
      try {
        let result;
        try {
          result = await capturePasswordSubmission(request, sender);
          if (result.error === "VAULT_NOT_BOUND") {
            result.appConfigured = Boolean(normalizeAppOrigin((await getSettings()).appOrigin));
          }
        } catch {
          result = { ok: false, error: "CAPTURE_FAILED" };
        }
        if (result.ok === true && Number.isSafeInteger(sender.tab?.id)) {
          const pageUi = await createCapturePageUi(sender.tab.id, result.id, request.username, sender.documentId, sender.origin).catch(() => null);
          await announcePasswordCaptureCandidate(sender.tab.id, result.id, pageUi).catch(() => undefined);
        } else if (result.error === "CAPTURE_QUEUE_FULL" || result.error === "VAULT_NOT_BOUND" ||
          result.error === "CAPTURE_FAILED") {
          const failureNoticeId = await storePasswordCaptureFailureNotice(result, sender, failureNoticeContext).catch(() => null);
          const notificationDelivered = await announcePasswordCaptureFailure(sender.tab?.id, result).catch(() => false);
          if (notificationDelivered) {
            if (failureNoticeId) await removePasswordCaptureFailureNoticeById(failureNoticeId).catch(() => false);
            sendResponse({ ...result, notificationDelivered: true }); return;
          }
          const failureNoticeReady = failureNoticeId && await announceReadyPasswordCaptureFailureNotice(failureNoticeId, sender, failureNoticeContext).catch(() => false);
          sendResponse(failureNoticeReady ? { ...result, failureNoticeStored: true, failureNoticeId } : result); return;
        }
        sendResponse(result); return;
      } finally {
        releasePasswordCaptureFailureNoticeContext(failureNoticeContext);
      }
    }
    // ---- Recording mode (popup and content.js) ----
    if (request?.type === "KV_RECORD_EVENT") { sendResponse(await appendRecordEvent(request, sender)); return }
    if (request?.type === "KV_RECORD_SUGGEST") { sendResponse(await suggestRecording(sender)); return }
    if (request?.type === "KV_RECORD_START") { sendResponse(await startRecording(Number(request.tabId))); return }
    if (request?.type === "KV_RECORD_STOP") { sendResponse(await stopRecording(String(request.recordId ?? ""), true)); return }
    if (request?.type === "KV_RECORD_CANCEL") { sendResponse(await stopRecording(String(request.recordId ?? ""), false)); return }
    if (request?.type === "KV_RECORD_STATUS") { sendResponse(await recordingStatus(Number(request.tabId))); return }
    if (request?.type === "KV_RECORD_SAVE") { sendResponse(await saveRecording(String(request.recordId ?? ""), typeof request.entryId === "string" ? request.entryId : "", request.title)); return }
    if (request?.type === "KV_RECORD_OBSERVE") { sendResponse(await observeForRecordingSuggestion(Number(request.tabId))); return }
    if (request?.type === "KV_HANDOFF_WAITING") {
      // Only a count. The PWA uses it to hold the auto-lock open while a person is being asked
      // to approve something; naming the app or the entry here would leak more than that needs.
      // Automatic delivery must not extend the auto-lock: a request being delivered without confirmation is not waiting
      // for a person. Counting it would let an app keep the vault open just by asking.
      const waiting = (await storedHandoffs()).filter((item) => item.expiresAt > Date.now() && item.autoDelivering !== true);
      sendResponse({ ok: true, count: waiting.length });
      return;
    }
    if (request?.type === "KV_STATUS") { const session = await getLiveSession(); sendResponse({ unlocked: Boolean(session), expiresAt: session?.expiresAt ?? null }); return }
    if (request?.type === "KV_AI_PREPARE_SETTINGS_CHANGE") {
      const session = await getLiveSession();
      await failPendingRequests("USER_CANCELLED");
      await clearBrokerState(session, true);
      if (session) await updateVaultSessionIfCurrent(session, withoutBrokerBinding);
      sendResponse({ ok: true }); return;
    }
    if (request?.type === "KV_AI_SETTINGS_CHANGED") {
      const session = await getLiveSession();
      await clearBrokerState(session, true);
      if (session) await updateVaultSessionIfCurrent(session, current => {
        const { brokerSessionId, brokerExpiresAt, ...rest } = current;
        return rest;
      });
      sendResponse({ ok: true }); return;
    }
    if (request?.type === "KV_AI_PENDING") {
      let session = await getLiveSession();
      if (session && (await getSettings()).aiBrokerEnabled) session = await bindBrokerToActiveTab(session, Number(request.tabId));
      const pending = session ? await pollBroker().catch(async () => (await chrome.storage.session.get(PENDING_KEY))[PENDING_KEY] ?? []) : [];
      sendResponse({ ok: true, pending }); return;
    }
    if (request?.type === "KV_AUTOTYPE_NOTICE") {
      const stored = await chrome.storage.session.get(AUTO_TYPE_NOTICE_KEY);
      const notice = stored[AUTO_TYPE_NOTICE_KEY];
      if (!notice || notice.tabId !== Number(request.tabId) || notice.expiresAt <= Date.now()) { sendResponse({ ok: true, notice: null }); return }
      await chrome.storage.session.remove(AUTO_TYPE_NOTICE_KEY);
      sendResponse({ ok: true, notice: { reason: notice.reason, fallback: notice.fallback ?? null } }); return;
    }
    if (request?.type === "KV_AUTOTYPE_SUBMIT_PENDING") { sendResponse({ ok: true, pending: await pendingSubmitConfirmation(Number(request.tabId)) }); return }
    if (request?.type === "KV_AUTOTYPE_SUBMIT_CONFIRM") { sendResponse(await confirmAutoTypeSubmit(String(request.executionId ?? ""), request.approved === true)); return }
    if (request?.type === "KV_APP_HANDOFF_PENDING") {
      const pending = await pollAppHandoffs().catch(async () => storedHandoffs());
      sendResponse({ ok: true, pending }); return;
    }
    // Approval screen: the popup takes the pending request and a person approves or denies it once.
    if (request?.type === "KV_APP_PAIRING_PENDING") {
      await pollPairings().catch(() => undefined);
      sendResponse(await pairingContext()); return;
    }
    if (request?.type === "KV_APP_PAIRING_APPROVE") { sendResponse(await approvePairing(String(request.pairingId ?? ""))); return }
    if (request?.type === "KV_APP_PAIRING_DENY") { sendResponse(await denyPairing(String(request.pairingId ?? ""))); return }
    if (request?.type === "KV_APP_HANDOFF_CONTEXT") { sendResponse(await handoffContext(String(request.handoffId ?? ""))); return }
    if (request?.type === "KV_APP_HANDOFF_APPROVE") { sendResponse(await approveAppHandoff(String(request.handoffId ?? ""), String(request.selectionId ?? ""), String(request.credentialId ?? ""), String(request.apiCredentialId ?? ""), request.remember === true)); return }
    if (request?.type === "KV_APP_HANDOFF_DENY") { sendResponse(await denyAppHandoff(String(request.handoffId ?? ""))); return }
    if (request?.type === "KV_AI_APPROVAL_CONTEXT") { sendResponse(await approvalContext(String(request.requestId ?? ""), Number(request.tabId))); return }
    if (request?.type === "KV_AI_APPROVE") { sendResponse(await approveAiRequest(String(request.approvalId ?? ""), Number(request.tabId), request.lanHttpConfirmed, request.cardChoice)); return }
    if (request?.type === "KV_AI_DENY") { sendResponse(await denyAiRequest(String(request.requestId ?? ""))); return }
    if (request?.type === "KV_SIGN_IN_WITH_NOTICE") {
      if (!sender.tab || sender.frameId !== 0 || typeof sender.url !== "string") { sendResponse(null); return }
      const session = await getLiveSession();
      const match = session ? matchingSignInWithCredentials(session, sender.url)[0] : undefined;
      sendResponse(match ? signInWithNotice(match.credential.signInWith) : null); return;
    }
    if (request?.type === "KV_PAGE_UI_OPEN") { sendResponse(await openInlinePageUi(sender, request)); return; }
    if (request?.type === "KV_PAGE_UI_DATA") { sendResponse(await pageUiData(request, sender)); return; }
    if (request?.type === "KV_PAGE_UI_GATE") { sendResponse(await pageUiGate(request, sender)); return; }
    if (request?.type === "KV_PAGE_UI_ACTION") { sendResponse(await pageUiAction(request, sender)); return; }
    if (request?.type === "KV_PAGE_UI_UNAVAILABLE") { sendResponse(await pageUiUnavailable(request, sender)); return; }
    if (request?.type === "KV_CANDIDATES") {
      const session = await getLiveSession();
      if (!session) { sendResponse({ ok: false, error: "LOCKED" }); return }
      const tabId = request.tabId;
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!Number.isSafeInteger(tabId) || activeTab?.id !== tabId) {
        sendResponse({ ok: false, error: "TAB_CHANGED" }); return;
      }
      const captured = await captureTopDocument(tabId, { requireDocumentId: false }).catch(() => null);
      if (!captured) { sendResponse({ ok: false, error: "TAB_CHANGED" }); return; }
      const pageUrl = captured.url;
      const candidates = matchingCredentials(session, pageUrl).map(({ credential, score }) => ({ id: credential.id, title: credential.title, path: credential.path, usernameHint: usernameHint(credential.username), score }));
      const policy = classifyAutofillUrl(pageUrl);
      const fillItems = policy.allowed && policy.transport === "https"
        ? (session.fillItems ?? []).map(({ id, title, path, kind }) => ({ id, title, path, kind })) : [];
      // Only with no candidate at all, name the items whose host looks similar, so that an empty list is not silent.
      const useOnly = classifyAutofillUrl(pageUrl).transport === "https" ? findUseOnlyCandidates(await storedUseOnlyItems(), pageUrl) : [];
      const lookalikes = candidates.length === 0 && useOnly.length === 0 ? lookalikeVaultEntries(session.credentials, pageUrl) : [];
      sendResponse({ ok: true, candidates, fillItems, useOnly, lookalikes }); return;
    }
    if (request?.type === "KV_USE_ONLY_FILL") {
      // Only the popup (an extension page, not a tab) may open a capsule; a content script may not.
      if (sender.id !== chrome.runtime.id || sender.tab) { sendResponse({ ok: false, error: "INVALID_REQUEST" }); return }
      sendResponse(await fillUseOnly(request)); return;
    }
    if (request?.type === "KV_FILL") {
      if (sender.id !== chrome.runtime.id || sender.tab) { sendResponse({ ok: false, error: "INVALID_REQUEST" }); return; }
      sendResponse(await fillCredential(request)); return;
    }
    if (request?.type === "KV_FILL_ITEM") {
      // Only a click in the extension popup may start this path. Content scripts and ordinary pages cannot.
      if (sender.id !== chrome.runtime.id || sender.tab) { sendResponse({ ok: false, error: "INVALID_REQUEST" }); return }
      const session = await getLiveSession();
      if (!session) { sendResponse({ ok: false, error: "LOCKED" }); return }
      const tabId = Number(request.tabId);
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.id || tab.id !== tabId) { sendResponse({ ok: false, error: "TAB_CHANGED" }); return }
      const captured = await captureTopDocument(tabId).catch(() => null);
      if (!captured || classifyAutofillUrl(captured.url).transport !== "https") { sendResponse({ ok: false, error: "URL_NOT_ALLOWED" }); return }
      const item = (session.fillItems ?? []).find((candidate) => candidate.id === request.itemId);
      if (!item) { sendResponse({ ok: false, error: "CANDIDATE_MISMATCH" }); return }
      const includeSecurityCode = request.includeSecurityCode === true;
      await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["structured-fill.js", "content.js"] });
      const finalCapture = await captureTopDocument(tabId).catch(() => null);
      if (!finalCapture || finalCapture.documentId !== captured.documentId || finalCapture.url !== captured.url) { sendResponse({ ok: false, error: "TAB_CHANGED" }); return }
      const result = await chrome.tabs.sendMessage(tabId, { type: "KV_STRUCTURED_FILL", kind: item.kind, fields: item.fields, includeSecurityCode }, { documentId: captured.documentId })
        .catch(() => ({ ok: false, error: "FORM_NOT_FOUND" }));
      if (!result?.ok) { sendResponse({ ok: false, error: result?.error }); return }
      const requiresSecurityCode = item.kind === "card" && !includeSecurityCode && result.securityCodeAvailable === true;
      await scrubFillItem(session, item.id, requiresSecurityCode);
      await recordFillUse(item.id);
      sendResponse({ ok: true, requiresSecurityCode }); return;
    }
    sendResponse({ ok: false, error: "INVALID_REQUEST" });
  })().catch(() => sendResponse({ ok: false, error: "INTERNAL_ERROR" }));
  return true;
});
