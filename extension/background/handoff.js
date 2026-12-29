// ---- Local-app handoff (registered loopback apps such as Mail-Thunder) ----
// The broker never sees secret values; after one human approval the extension posts the
// selected credential straight to the app's registered 127.0.0.1 deliverUrl.
// Split out of background.js; every worker dependency (broker fetch, live session, storage, badge)
// is injected through `createHandoff` so this module has no hidden globals beyond `fetch`.

import {
  MAX_ROTATION_RECORDS, ROTATION_OUTCOMES_KEY, ROTATION_PURPOSE,
  foldRotationOutcomes, stageRotationRecord, toDurableRecord, unresolvedNotice, validateBrokerRotation, validateStagedRecord,
} from "../password-rotation.js";
import {
  APP_DELIVERY_LOGS_KEY, APP_GRANT_PROPOSALS_KEY, AUTO_DELIVERABLE_PURPOSES, AUTO_DELIVERY_NOTICE_KEY,
  AUTO_DELIVERY_NOTICE_MS, AUTO_DELIVERY_TIMES_KEY, MAX_PENDING_RECORDS,
  autoDeliveryDecision, deliveryLogRecord, grantProposal, recordAutoDelivery,
  shortHash, validateAppGrants, validateAppIdentity, validateDeliveryLog, validateGrantProposal,
} from "../app-grant.js";
// Connection requests waiting for approval are part of the toolbar count. Only the storage key is borrowed.
import { PAIRING_PENDING_KEY } from "./app-pairing.js";
import { createRotationStore } from "./rotation-store.js";
import { protectHandoffDelivery } from "../security.js";
import { t } from "../i18n.js";

export const HANDOFF_PENDING_KEY = "appHandoffPending";
export const HANDOFF_GRANT_KEY = "appHandoffGrant";
export const HANDOFF_GRANT_MS = 15 * 60 * 1000;
/** How long before a held request expires the extension gives up and names LOCKED as the cause. */
export const HANDOFF_LOCKED_REPORT_MARGIN_MS = 10 * 1000;
/** `mail.account.provision` — one approval creates the mailbox at the provider and registers it. */
export const PROVISION_PURPOSE = "mail_account_provision";
export const HANDOFF_PURPOSES = Object.freeze({
  mail_account: t("メールアカウント登録"),
  site_login: t("サイトへログイン"),
  app_unlock: t("アプリを解錠"),
  // The app changes the mailbox password at the provider, so this approval hands over the
  // current value *and* a value Key Vault generates here. Neither is ever displayed.
  [ROTATION_PURPOSE]: t("メールボックスのパスワード更新"),
  // The app creates the mailbox at the provider with the password the vault already holds
  // for that address. Key Vault generates nothing here - the vault stays the authoritative copy.
  [PROVISION_PURPOSE]: t("メールボックスの新規作成"),
});
/**
 * The purposes whose delivery carries provider API material next to the credential. Both put
 * two candidate groups in front of the person in a single popup, and both refuse to deliver without one
 * pick from each - without the key the app cannot reach the provider at all.
 */
export const API_KEY_PURPOSES = Object.freeze([ROTATION_PURPOSE, PROVISION_PURPOSE]);

function handoffChoiceKey({ credential }) {
  return JSON.stringify([credential.space, credential.id]);
}
/**
 * Where the provider API key entry lives in the vault (the XServer API key entry, URL
 * `https://api.xserver.ne.jp`, username = server ID, password = API key). Mail-Thunder sends this host
 * inside `match.hosts` for a provisioning run and not at all for a rotation, so the extension -
 * which owns candidate selection - names it here rather than trusting the request to.
 */
export const XSERVER_API_HOST = "api.xserver.ne.jp";
const TOKEN_43 = /^[A-Za-z0-9_-]{43}$/;

/** The matcher that selects the API key entry, or `null` for a purpose that asks for no key. */
export function apiKeyMatch(purpose, apiMatch) {
  if (!API_KEY_PURPOSES.includes(purpose)) return null;
  return apiMatch ?? { email: "", hosts: [XSERVER_API_HOST] };
}

/**
 * The delivery body Mail-Thunder's `/v1/keyvault/deliver` accepts, keyed by purpose. The shapes are the
 * ones its receiver validates (`src-tauri/src/mail/keyvault.rs`: `DeliveredRotation` / `DeliveredApi`),
 * and the receiver refuses any material the purpose did not ask for - so this is the only place that
 * decides what goes on the wire.
 *
 *   mail_account            credential only
 *   mail_password_rotation  credential (old value) + rotation { newPassword, apiKey, serverName, mailAccount }
 *   mail_account_provision  credential (the value the vault already holds) + api { apiKey, serverName }
 *
 * `siteOrigin` is a string, never null: an entry matched by address alone has no origin, and the receiver
 * types the field as a plain string that only defaults when the key is absent.
 */
export function handoffDeliveryBody({ purpose, requestId, handoffId, selected, apiSelected, newPassword }) {
  const body = {
    requestId, handoffId,
    credential: { username: selected.credential.username, password: selected.credential.password, totpSeed: null },
    siteOrigin: selected.siteOrigin ?? "",
  };
  // Server ID / initial domain of the XServer account, held as the API key entry's username.
  const serverName = apiSelected ? apiSelected.credential.username.trim() : "";
  if (purpose === ROTATION_PURPOSE) {
    return { ...body, rotation: { newPassword, apiKey: apiSelected.credential.password, serverName, mailAccount: selected.credential.username.trim() } };
  }
  if (purpose === PROVISION_PURPOSE) return { ...body, api: { apiKey: apiSelected.credential.password, serverName } };
  return body;
}

/** A matcher the broker forwards unchanged: `email` may be empty when hosts alone identify the entry. */
function validateHandoffMatch(match, { allowProfileOnly = false } = {}) {
  if (!match || typeof match !== "object" || typeof match.email !== "string" || match.email.length > 254) return null;
  if (!Array.isArray(match.hosts) || match.hosts.length > 10 || match.hosts.some((host) => typeof host !== "string" || host.length > 253)) return null;
  const profileHint = match.profileHint;
  if (profileHint !== undefined && (typeof profileHint !== "string" || profileHint.length < 1 || profileHint.length > 512 || profileHint !== profileHint.trim() || /[\u0000-\u001f\u007f]/u.test(profileHint))) return null;
  const fieldHints = match.fieldHints;
  if (fieldHints !== undefined && (!Array.isArray(fieldHints) || fieldHints.length < 1 || fieldHints.length > 8 ||
    fieldHints.some((hint) => typeof hint !== "string" || hint.length < 1 || hint.length > 80 || hint !== hint.trim() || /[\u0000-\u001f\u007f]/u.test(hint)))) return null;
  if (match.email === "" && match.hosts.length === 0 && !(allowProfileOnly && profileHint !== undefined)) return null;
  return { email: match.email, hosts: [...match.hosts], ...(profileHint === undefined ? {} : { profileHint }),
    ...(fieldHints === undefined ? {} : { fieldHints: [...fieldHints] }) };
}

/**
 * Tooltip for the toolbar icon. Requests expire in 120 s and the popup only opens
 * when the person clicks the icon, so a bare orange number is not enough to act
 * on -- the tooltip has to say what is waiting. (Pin the extension to the toolbar
 * as well: a badge on an icon hidden in Chrome's overflow menu is invisible.)
 */
export function badgeTitle(aiCount, handoffCount, locked = false, pairingCount = 0, passwordCaptureCount = 0) {
  if (aiCount + handoffCount + pairingCount + passwordCaptureCount === 0) return t("鍵ハブ");
  const approvalParts = [];
  if (handoffCount > 0) approvalParts.push(t("アプリへの資格情報の受け渡し {handoffCount}件", { handoffCount }));
  if (aiCount > 0) approvalParts.push(t("AIからの入力依頼 {aiCount}件", { aiCount }));
  // This asks whether an app may connect to the vault, not to hand over one secret, so it is counted in its own words.
  if (pairingCount > 0) approvalParts.push(t("アプリの金庫への接続要求 {pairingCount}件", { pairingCount }));
  const capturePart = passwordCaptureCount > 0
    ? t("ブラウザーのログイン情報の保存候補 {passwordCaptureCount}件。鍵ハブを開いて確認してください", { passwordCaptureCount })
    : "";
  // A held request is not actionable from the popup: the vault has to be opened first, and
  // saying "waiting for approval" there would send the person to a popup that can only answer LOCKED.
  // With only connection requests the deadline differs (a handoff has 120 seconds, a pairing 5 minutes).
  const deadline = aiCount + handoffCount > 0 ? t("約2分") : pairingCount > 0 ? t("約5分") : "";
  if (approvalParts.length === 0) return `${t("鍵ハブ")}: ${capturePart}`;
  const approvalNotice = locked
    ? t("鍵ハブ: {value} が解錠待ちです (鍵ハブを開いて解錠すると承認できます。{deadline}で期限切れ)", { value: approvalParts.join(t(" / ")), deadline })
    : t("鍵ハブ: {value} が承認待ちです (クリックして確認。{deadline}で期限切れ)", { value: approvalParts.join(t(" / ")), deadline });
  return capturePart ? `${approvalNotice}${t("。")}${capturePart}` : approvalNotice;
}

export function validatePendingHandoff(value, now = Date.now()) {
  if (!value || typeof value !== "object") return null;
  const { handoffId, appId, displayName, requestId, purpose, match, apiMatch, appIdentity, deliveryProtocol, createdAt, expiresAt } = value;
  if (
    typeof handoffId !== "string" || !TOKEN_43.test(handoffId) ||
    typeof appId !== "string" || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(appId) ||
    typeof displayName !== "string" || displayName.length < 1 || displayName.length > 80 ||
    typeof requestId !== "string" || requestId.length > 64 || typeof purpose !== "string" || !Object.hasOwn(HANDOFF_PURPOSES, purpose) ||
    (deliveryProtocol !== undefined && deliveryProtocol !== 2) ||
    typeof createdAt !== "number" || typeof expiresAt !== "number" || expiresAt <= now
  ) return null;
  const safeMatch = validateHandoffMatch(match, { allowProfileOnly: purpose === "app_unlock" });
  if (!safeMatch) return null;
  // A field-scoped application unlock is resolved from the desktop vault's raw entry fields.
  // The browser session contains only the ordinary username/password projection, so it must not
  // report a competing zero count or deliver a different field.
  if (purpose === "app_unlock" && safeMatch.fieldHints !== undefined) return null;
  // The second matcher exists only for an API-bearing purpose: it selects the provider API key entry.
  const safeApiMatch = apiMatch === undefined || apiMatch === null ? null : validateHandoffMatch(apiMatch);
  if (apiMatch !== undefined && apiMatch !== null && (!safeApiMatch || !API_KEY_PURPOSES.includes(purpose))) return null;
  // The executable the broker observed at register time. A malformed or absent value means
  // "not identifiable", which never blocks the human path - it only blocks unattended delivery.
  return { handoffId, appId, displayName, requestId, purpose, match: safeMatch, apiMatch: safeApiMatch,
    ...(deliveryProtocol === 2 ? { deliveryProtocol } : {}),
    appIdentity: validateAppIdentity(appIdentity), createdAt, expiresAt };
}

/**
 * @param {object} deps
 * @param {(path: string, init?: RequestInit) => Promise<Response>} deps.brokerFetch authenticated loopback broker call
 * @param {() => Promise<object|null>} deps.getLiveSession unlocked vault session or null
 * @param {() => Promise<{ aiBrokerEnabled?: boolean }>} deps.getSettings
 * @param {string} deps.aiPendingKey storage key of pending AI fill requests (for the shared badge count)
 * @param {(credentials: object[], match: object) => Array<{ credential: object, siteOrigin: string, matchReason: string }>} deps.handoffCandidates
 * @param {(username: string) => string} deps.usernameHint
 * @param {(value: unknown) => boolean} deps.isValidIntegrationToken
 * @param {(value: unknown) => boolean} deps.isLoopbackDeliverUrl
 * @param {chrome.storage.StorageArea} [deps.storage] defaults to chrome.storage.session
 * @param {typeof chrome.action} [deps.action] defaults to chrome.action
 * @param {typeof fetch} [deps.fetchImplementation]
 */
export function createHandoff({
  brokerFetch, getLiveSession, getSettings, aiPendingKey, handoffCandidates, usernameHint, isValidIntegrationToken, isLoopbackDeliverUrl,
  generateMailboxPassword,
  getPasswordCaptureCount = async () => 0,
  /** The vault's app grants, readable only while it is unlocked. Locked -> always []. */
  getAppGrants = async () => [],
  newId = () => crypto.randomUUID(),
  storage = chrome.storage.session, localStorageArea = chrome.storage.local, action = chrome.action, fetchImplementation = fetch, now = Date.now,
}) {
  /**
   * The candidate groups one popup offers: the mailbox credential, and the provider API key.
   * Mail-Thunder puts `api.xserver.ne.jp` into `match.hosts` for a provisioning run and sends no second
   * matcher at all, so without this split the API key entry would also show up as a mailbox candidate.
   * Splitting by *entry* rather than by request keeps the two groups disjoint for every purpose.
   */
  function splitCandidates(credentials, handoff) {
    const apiSelector = apiKeyMatch(handoff.purpose, handoff.apiMatch);
    const apiCandidates = apiSelector ? handoffCandidates(credentials, apiSelector) : [];
    const apiIds = new Set(apiCandidates.map(handoffChoiceKey));
    const discovery = handoff.purpose === "app_unlock" ? { appUnlock: true, appName: handoff.displayName } : undefined;
    const candidates = handoffCandidates(credentials, handoff.match, discovery).filter(candidate => !apiIds.has(handoffChoiceKey(candidate)));
    return { apiSelector, candidates, apiCandidates };
  }

  async function postHandoffResult(handoff, body) {
    return brokerFetch(`/v1/apps/${encodeURIComponent(handoff.appId)}/handoff/${encodeURIComponent(handoff.handoffId)}/result`, { method: "POST", body: JSON.stringify(body) });
  }

  function requestDeliveryGrant(handoff) {
    return postHandoffResult(handoff, {
      status: "approve",
      ...(handoff.deliveryProtocol === 2 ? { deliveryProtocol: 2 } : {}),
    });
  }

  async function storedHandoffs() {
    const stored = await storage.get(HANDOFF_PENDING_KEY);
    const handoffs = Array.isArray(stored[HANDOFF_PENDING_KEY]) ? stored[HANDOFF_PENDING_KEY] : [];
    const active = new Set(handoffs.filter(item => item?.expiresAt > now()).map(item => item.handoffId));
    for (const [selectionId, snapshot] of approvalSnapshots) {
      if (snapshot.expiresAt <= now() || !active.has(snapshot.handoffId)) approvalSnapshots.delete(selectionId);
    }
    return handoffs;
  }

  // ---- Standing permissions and delivery history ----
  // Neither holds a secret, so both live in chrome.storage.local. Only the app can write to the vault: the extension
  // queues them here, the app stores them encrypted, and what it acknowledges is removed (as with macro proposals).
  async function localList(key, validate) {
    const stored = await localStorageArea.get(key);
    return (Array.isArray(stored[key]) ? stored[key] : []).map(validate).filter(Boolean);
  }

  // A single worker owns these queues. Hold the slot from admission through the final
  // storage write so concurrent approvals, acknowledgements and broker polls cannot evict it.
  let writes = Promise.resolve();
  // Keep the displayed candidate snapshot only in this worker's memory. If the worker restarts,
  // an approval without a fresh context fails closed and the popup must show the candidates again.
  const approvalSnapshots = new Map();
  function clearApprovalSnapshots() { approvalSnapshots.clear(); }
  function withRecordLock(run) {
    const result = writes.then(run);
    writes = result.catch(() => {});
    return result;
  }

  async function hasRoom(key, validate) {
    return (await localList(key, validate)).length < MAX_PENDING_RECORDS;
  }

  async function appendLocal(key, validate, record) {
    const next = [...(await localList(key, validate)), record];
    await localStorageArea.set({ [key]: next });
  }

  /** Only the times of automatic deliveries, kept for an hour for the limits. No targets, no secrets. */
  async function autoDeliveryTimes() {
    const stored = await localStorageArea.get(AUTO_DELIVERY_TIMES_KEY);
    return Array.isArray(stored[AUTO_DELIVERY_TIMES_KEY]) ? stored[AUTO_DELIVERY_TIMES_KEY] : [];
  }

  /**
   * With no popup shown, this is the only way a person can notice a delivery afterwards. Never holds secret values,
   * passwords, tokens or request bodies; deliveryLogRecord has no place for them.
   */
  async function recordDelivery({ handoff, selected, auto, result }) {
    await appendLocal(APP_DELIVERY_LOGS_KEY, validateDeliveryLog, deliveryLogRecord({
      id: newId(), at: new Date(now()).toISOString(),
      // The app that writes the vault fills in the device name. The extension does not know which device this is.
      deviceId: "",
      appId: handoff.appId, appLabel: handoff.displayName,
      entryId: selected?.credential.id ?? "", entrySpace: selected?.credential.space, entryPath: selected?.credential.path ?? "",
      auto, result,
    }));
  }

  /** A standing grant is staged only after an explicit approval that remembers the selected item. */
  async function stageGrantProposal(handoff, selected) {
    await appendLocal(APP_GRANT_PROPOSALS_KEY, validateGrantProposal, grantProposal({
      proposalId: newId(), appId: handoff.appId, appLabel: handoff.displayName,
      entryId: selected.credential.id, entrySpace: selected.credential.space, purpose: handoff.purpose,
      appIdentity: handoff.appIdentity, createdAt: new Date(now()).toISOString(),
    }));
  }

  async function grantRecords() {
    const proposals = await localList(APP_GRANT_PROPOSALS_KEY, validateGrantProposal);
    const logs = await localList(APP_DELIVERY_LOGS_KEY, validateDeliveryLog);
    return { ok: true, proposals, logs };
  }

  function ackGrantRecords({ proposalIds, logIds }) {
    return withRecordLock(async () => {
      const { proposals, logs } = await grantRecords();
      const receivedProposals = new Set(Array.isArray(proposalIds) ? proposalIds : []);
      const receivedLogs = new Set(Array.isArray(logIds) ? logIds : []);
      await localStorageArea.set({
        [APP_GRANT_PROPOSALS_KEY]: proposals.filter(item => !receivedProposals.has(item.proposalId)),
        [APP_DELIVERY_LOGS_KEY]: logs.filter(item => !receivedLogs.has(item.id)),
      });
      return { ok: true };
    });
  }

  // ---- Rotation records ----
  // Two lists, split by whether the record still carries a secret:
  //   rotation-store   the generated new password, from staging until the PWA has written it into the
  //                    encrypted entry as a pending value. In memory, with a sealed copy on disk.
  //   storage.local    the same record without the value, once the vault holds it. Durable, so a promote
  //                    or rollback that arrives after a browser restart still finds its entry.
  async function readRecords(area, key) {
    const stored = await area.get(key);
    return (Array.isArray(stored[key]) ? stored[key] : []).map(validateStagedRecord).filter(Boolean);
  }

  const rotationStore = createRotationStore({ storage, localStorageArea });
  const stagedRecords = () => rotationStore.read();
  const durableRecords = () => readRecords(localStorageArea, ROTATION_OUTCOMES_KEY);

  async function stageRotation(record) {
    const staged = [...(await stagedRecords()).filter((item) => item.handoffId !== record.handoffId), record];
    await rotationStore.write(staged);
  }

  async function unstageRotation(handoffId) {
    await rotationStore.write((await stagedRecords()).filter((item) => item.handoffId !== handoffId));
  }

  /**
   * Reads the broker's rotation list and folds promote / rollback / 24 h-unresolved into both lists.
   * Returns the records still waiting for a human decision (shown at the next rotate request).
   */
  async function pollRotations() {
    const settings = await getSettings();
    if (!settings.aiBrokerEnabled) return [];
    let rotations = [];
    try {
      const response = await brokerFetch("/v1/apps/rotations");
      const result = await response.json();
      rotations = (Array.isArray(result.rotations) ? result.rotations : []).map(validateBrokerRotation).filter(Boolean);
    } catch {
      // A broker that is down decides nothing: the records stay exactly as they are.
      return unresolvedNotice([...(await stagedRecords()), ...(await durableRecords())], null, now());
    }
    const before = await stagedRecords();
    const staged = foldRotationOutcomes(before, rotations, now());
    const durable = foldRotationOutcomes(await durableRecords(), rotations, now());
    if (staged.records.some((record, index) => record !== before[index])) await rotationStore.write(staged.records);
    await localStorageArea.set({ [ROTATION_OUTCOMES_KEY]: durable.records });
    return unresolvedNotice([...staged.records, ...durable.records], null, now());
  }

  /** The PWA (the only writer of the encrypted vault) reads staged values and outcomes through this. */
  async function rotationRecords() {
    return { ok: true, records: [...(await stagedRecords()), ...(await durableRecords())] };
  }

  /**
   * Acknowledges what the PWA persisted. A staged record whose value now lives in the vault loses its
   * secret and moves to disk; a record whose outcome has been applied is dropped altogether.
   */
  async function ackRotationRecords(receipts) {
    if (!Array.isArray(receipts)) return { ok: false };
    const staged = await stagedRecords();
    const durable = await durableRecords();
    const matches = record => receipts.some(receipt =>
      receipt?.handoffId === record.handoffId && receipt.outcome === record.outcome);
    const kept = new Map(durable.filter(record => !record.outcome || !matches(record)).map(record => [record.handoffId, record]));
    for (const record of staged) {
      if (!record.outcome && matches(record) && !kept.has(record.handoffId)) kept.set(record.handoffId, toDurableRecord(record));
    }
    // Write the durable pointer first. A failed second write can be retried without losing the staged value.
    await localStorageArea.set({ [ROTATION_OUTCOMES_KEY]: [...kept.values()] });
    if (staged.some(matches)) await rotationStore.write(staged.filter(record => !matches(record)));
    return { ok: true };
  }

  // Same shape as background.js `reportBrokerFailure` for the AI fill path: the broker only accepts a
  // terminal `failed` together with the one-shot execution token, so a redacted failure is reported as
  // approve -> failed. Nothing is delivered on this path; the grant is used and dropped in memory.
  async function reportHandoffFailure(handoff, errorCode) {
    try {
      const response = await requestDeliveryGrant(handoff);
      const grant = await response.json();
      if (typeof grant?.executionToken !== "string" || !TOKEN_43.test(grant.executionToken)) throw new Error("INVALID_EXECUTION_TOKEN");
      await postHandoffResult(handoff, { status: "failed", executionToken: grant.executionToken, errorCode });
    } catch {
      // Fail closed: an unreported handoff still expires at the broker after 120 s.
    }
    await consumeHandoff(handoff.handoffId);
  }

  /** Reports `errorCode` for every handoff this worker still holds (vault lock / session expiry). */
  async function failStoredHandoffs(errorCode) {
    for (const handoff of await storedHandoffs()) await reportHandoffFailure(handoff, errorCode);
  }

  async function updateBadge(locked = false) {
    const stored = await storage.get([aiPendingKey, HANDOFF_PENDING_KEY, AUTO_DELIVERY_NOTICE_KEY, PAIRING_PENDING_KEY]);
    const aiCount = Array.isArray(stored[aiPendingKey]) ? stored[aiPendingKey].length : 0;
    // This is also the only place a person can notice a connection request waiting for approval.
    const pairingCount = Array.isArray(stored[PAIRING_PENDING_KEY]) ? stored[PAIRING_PENDING_KEY].length : 0;
    const passwordCaptureCount = await getPasswordCaptureCount();
    // A request in the middle of an automatic delivery is not waiting for a person, so it is not counted.
    const handoffCount = (Array.isArray(stored[HANDOFF_PENDING_KEY]) ? stored[HANDOFF_PENDING_KEY] : []).filter((item) => item?.autoDelivering !== true).length;
    const count = aiCount + handoffCount + pairingCount + passwordCaptureCount;
    // Nothing is delivered silently: with no approval waiting, the latest automatic delivery shows briefly.
    const notice = stored[AUTO_DELIVERY_NOTICE_KEY];
    // While locked, asking to unlock comes first: what the person must do now outranks a report of the last delivery.
    const showNotice = count === 0 && !locked && notice && typeof notice.expiresAt === "number" && notice.expiresAt > now();
    if (showNotice) {
      await action.setBadgeBackgroundColor({ color: "#1f6f4a" });
      await action.setBadgeText({ text: t("済") });
      await action.setTitle({ title: t("鍵ハブ: {appLabel} へ {entryPath} を解錠中の一致項目として渡しました。履歴はアプリの「アプリへの受け渡し履歴」で確認できます", { appLabel: notice.appLabel, entryPath: notice.entryPath }) });
      return;
    }
    await action.setBadgeBackgroundColor({ color: locked ? "#b3261e" : "#c7771d" });
    await action.setBadgeText({ text: count ? String(Math.min(count, 99)) : "" });
    await action.setTitle({ title: badgeTitle(aiCount, handoffCount, locked, pairingCount, passwordCaptureCount) });
  }

  async function pollAppHandoffs() {
    const settings = await getSettings();
    if (!settings.aiBrokerEnabled) { await storage.remove(HANDOFF_PENDING_KEY); await updateBadge(); return []; }
    const response = await brokerFetch("/v1/apps/pending");
    const result = await response.json();
    const raw = Array.isArray(result.handoffs) ? result.handoffs : [];
    const pending = raw.map((item) => validatePendingHandoff(item, now())).filter(Boolean);
    const session = await getLiveSession();
    if (!session) {
      // Held, not killed. Failing on sight made a locked vault fatal: the request died in the
      // same second it arrived, so every mailbox registration had to be preceded by a fresh
      // unlock and re-run. A request lives 120 s of its own, which is enough time to open the
      // vault -- and the app keeps polling for exactly that long, so nothing is lost by waiting.
      // LOCKED is still what the app hears, only at the point where the time really did run out.
      const open = new Set(pending.map((item) => item.handoffId));
      for (const held of await storedHandoffs()) {
        if (!open.has(held.handoffId)) await reportHandoffFailure(held, "LOCKED");
      }
      // Reported just before the request dies, not after: once the broker expires it the app is
      // told "expired" and the actual cause -- the vault was never opened -- is lost.
      const held = [];
      for (const item of pending) {
        if (item.expiresAt - now() <= HANDOFF_LOCKED_REPORT_MARGIN_MS) await reportHandoffFailure(item, "LOCKED");
        else held.push(item);
      }
      await storage.set({ [HANDOFF_PENDING_KEY]: held });
      await updateBadge(true);
      return held;
    }
    // Keyed on "has this app been told anything yet", not on "have we seen this id before": a request
    // held through a lock is already in storage but was never reported, and an app that never hears
    // its candidate count cannot stop waiting when the answer is 0.
    const reported = new Set((await storedHandoffs()).filter((item) => item.reported).map((item) => item.handoffId));
    const next = [];
    for (const handoff of pending) {
      if (!reported.has(handoff.handoffId)) {
        // Only the mailbox group is counted: an app that hears 0 stops waiting, and a missing API key entry
        // is a different problem, named in the popup rather than reported as "nothing matches".
        const candidateCount = splitCandidates(session.credentials, handoff).candidates.length;
        await postHandoffResult(handoff, { status: "seen", candidateCount }).catch(() => undefined);
      }
      next.push({ ...handoff, reported: true });
    }
    await storage.set({ [HANDOFF_PENDING_KEY]: next });
    await updateBadge();
    const remaining = [];
    for (const handoff of next) {
      const delivered = await autoDeliver(handoff, session).catch(() => false);
      if (!delivered) remaining.push(handoff);
    }
    return remaining;
  }

  /**
   * @returns {Promise<boolean>} true = no longer waiting for a person's approval (delivered, or failed for good)
   */
  async function autoDeliver(handoff, session) {
    const { candidates } = splitCandidates(session.credentials, handoff);
    const decision = autoDeliveryDecision({
      unlocked: true, candidates, grants: await getAppGrants(), appId: handoff.appId, purpose: handoff.purpose,
      appIdentity: handoff.appIdentity, times: await autoDeliveryTimes(), now: now(),
    });
    if (!decision.auto) return false;
    const result = await deliverSelected(handoff, decision.candidate, null, { auto: true, trackRate: true });
    if (["EXTENSION_QUEUE_FULL", "LOCKED", "EXPIRED", "CANDIDATE_MISMATCH"].includes(result.error)) return false;
    if (result.ok) {
      await storage.set({ [AUTO_DELIVERY_NOTICE_KEY]: {
        appLabel: handoff.displayName, entryPath: decision.candidate.credential.path, expiresAt: now() + AUTO_DELIVERY_NOTICE_MS,
      } });
      await updateBadge();
    }
    return true;
  }

  async function consumeHandoff(handoffId) {
    approvalSnapshots.delete(handoffId);
    const next = (await storedHandoffs()).filter((item) => item.handoffId !== handoffId);
    await storage.set({ [HANDOFF_PENDING_KEY]: next });
    await storage.remove(HANDOFF_GRANT_KEY);
    await updateBadge();
  }

  async function handoffContext(handoffId) {
    const session = await getLiveSession();
    if (!session) { clearApprovalSnapshots(); return { ok: false, error: "LOCKED" }; }
    const handoff = (await storedHandoffs()).find((item) => item.handoffId === handoffId);
    if (!handoff) return { ok: false, error: "EXPIRED" };
    if (handoff.expiresAt <= now()) { await consumeHandoff(handoffId); return { ok: false, error: "EXPIRED" }; }
    // Nothing here carries a password: an entry is described by its title, path and a masked ID only.
    const describe = (group) => group.map((candidate) => {
      const { credential, siteOrigin, matchReason } = candidate;
      return { id: handoffChoiceKey(candidate), title: credential.title, path: credential.path,
        usernameHint: usernameHint(credential.username), siteOrigin, matchReason };
    });
    const rotation = handoff.purpose === ROTATION_PURPOSE;
    const { apiSelector, candidates, apiCandidates } = splitCandidates(session.credentials, handoff);
    // Shows why this screen appeared, that is, why the delivery was not automatic. Being over the rate and having no
    // permission at all call for different actions.
    const observed = validateAppIdentity(handoff.appIdentity);
    const grants = validateAppGrants(await getAppGrants());
    const times = await autoDeliveryTimes();
    const decision = autoDeliveryDecision({
      unlocked: true, candidates, grants, appId: handoff.appId, purpose: handoff.purpose,
      appIdentity: handoff.appIdentity, times, now: now(),
    });
    // Only when the executable changed: show both paths and the first 8 digits of both hashes for a person to judge.
    const changed = decision.reason === "APP_IDENTITY_CHANGED" ? decision.grant : null;
    // The exact credentials stay only in ephemeral worker memory; nothing secret goes into storage.
    // Only the newest view for a request remains approvable. Old popup windows carry a stale ID
    // and cannot borrow the snapshot from a newer render of the same request.
    for (const [selectionId, snapshot] of approvalSnapshots) {
      if (snapshot.handoffId === handoffId) approvalSnapshots.delete(selectionId);
    }
    const selectionId = newId();
    approvalSnapshots.set(selectionId, { handoffId, candidates: JSON.stringify(candidates),
      apiCandidates: JSON.stringify(apiCandidates), expiresAt: handoff.expiresAt });
    return {
      ok: true, handoffId, selectionId, appId: handoff.appId, displayName: handoff.displayName, purposeLabel: HANDOFF_PURPOSES[handoff.purpose],
      purpose: handoff.purpose, match: handoff.match, apiMatch: apiSelector, expiresAt: handoff.expiresAt,
      candidates: describe(candidates),
      apiCandidates: describe(apiCandidates),
      autoReason: decision.reason,
      // The approval is recorded only for the item the person chose.
      canRemember: observed !== null && AUTO_DELIVERABLE_PURPOSES.includes(handoff.purpose),
      appIdentity: observed ? { path: observed.path, shortHash: shortHash(observed.sha256) } : null,
      grantIdentity: changed ? { path: changed.binaryPath, shortHash: shortHash(changed.binarySha256), updatedAt: changed.identityUpdatedAt ?? changed.createdAt } : null,
      // A rotation whose result never came back is put in front of the human before another one starts.
      unresolved: rotation ? unresolvedNotice([...(await stagedRecords()), ...(await durableRecords())], null, now()) : [] };
  }

  function denyAppHandoff(handoffId) {
    return withRecordLock(async () => {
      if (!await hasRoom(APP_DELIVERY_LOGS_KEY, validateDeliveryLog)) return { ok: false, error: "EXTENSION_QUEUE_FULL" };
      return denyWithRoom(handoffId);
    });
  }

  async function denyWithRoom(handoffId) {
    const handoff = (await storedHandoffs()).find((item) => item.handoffId === handoffId);
    if (!handoff) return { ok: false, error: "EXPIRED" };
    await postHandoffResult(handoff, { status: "denied" }).catch(() => undefined);
    await recordDelivery({ handoff, selected: null, auto: false, result: "DENIED" });
    await consumeHandoff(handoffId);
    return { ok: true };
  }

  async function approveAppHandoff(handoffId, selectionId, credentialId, apiCredentialId, remember = false) {
    const handoff = (await storedHandoffs()).find((item) => item.handoffId === handoffId);
    const session = await getLiveSession();
    if (!session) { clearApprovalSnapshots(); if (handoff) await reportHandoffFailure(handoff, "LOCKED"); return { ok: false, error: "LOCKED" }; }
    if (!handoff || handoff.expiresAt <= now()) { if (handoff) await consumeHandoff(handoffId); return { ok: false, error: "EXPIRED" }; }
    const displayed = approvalSnapshots.get(selectionId);
    if (!displayed || displayed.handoffId !== handoffId || displayed.expiresAt <= now()) return { ok: false, error: "CANDIDATE_MISMATCH" };
    const { apiSelector, candidates, apiCandidates } = splitCandidates(session.credentials, handoff);
    if (JSON.stringify(candidates) !== displayed.candidates || JSON.stringify(apiCandidates) !== displayed.apiCandidates) {
      approvalSnapshots.delete(selectionId);
      return { ok: false, error: "CANDIDATE_MISMATCH" };
    }
    const selected = candidates.find(candidate => handoffChoiceKey(candidate) === credentialId);
    if (!selected) { await denyAppHandoff(handoffId); return { ok: false, error: "CANDIDATE_MISMATCH" }; }
    const rotation = handoff.purpose === ROTATION_PURPOSE;
    // One approval covers both entries. The API key entry is matched by host alone and is
    // required whenever the purpose asks for it - without it the app cannot reach the provider at all.
    const apiSelected = apiSelector ? apiCandidates.find(candidate => handoffChoiceKey(candidate) === apiCredentialId) : null;
    // The receiver refuses an incomplete shape (no API key, and for a rotation no server name), so an entry
    // that cannot fill it is caught here instead of after a password has been generated and staged.
    const apiUsable = apiSelected && apiSelected.credential.password !== ""
      && (!rotation || apiSelected.credential.username.trim() !== "");
    if (apiSelector && !apiUsable) { await denyAppHandoff(handoffId); return { ok: false, error: "CANDIDATE_MISMATCH" }; }
    const saveGrant = remember === true && AUTO_DELIVERABLE_PURPOSES.includes(handoff.purpose) &&
      validateAppIdentity(handoff.appIdentity) !== null;
    approvalSnapshots.delete(selectionId);
    return deliverSelected(handoff, selected, apiSelected, { auto: false, saveGrant, approvalSnapshot: displayed });
  }

  /**
   * The only way from an approval (by a person or automatic) to a delivery. `auto` changes one bit in the audit
   * record; the broker's state changes, the HMAC signature and the direct POST are exactly the same.
   */
  function deliverSelected(handoff, selected, apiSelected, { auto, saveGrant = false, trackRate = false, approvalSnapshot = null }) {
    return withRecordLock(async () => {
      // Candidate selection happens before admission to this queue. The vault can be locked, or
      // the entry can change, while another queue write is ahead of this delivery; re-read both
      // the live session and pending request after acquiring the slot before using any secret.
      const liveSession = await getLiveSession();
      const currentHandoff = (await storedHandoffs()).find(item => item.handoffId === handoff.handoffId);
      if (!liveSession) return { ok: false, error: "LOCKED" };
      if (!currentHandoff || currentHandoff.expiresAt <= now()) return { ok: false, error: "EXPIRED" };
      const { candidates, apiCandidates } = splitCandidates(liveSession.credentials, currentHandoff);
      if (!auto && (!approvalSnapshot || JSON.stringify(candidates) !== approvalSnapshot.candidates ||
          JSON.stringify(apiCandidates) !== approvalSnapshot.apiCandidates)) return { ok: false, error: "CANDIDATE_MISMATCH" };
      const currentSelected = candidates.find(item => handoffChoiceKey(item) === handoffChoiceKey(selected));
      const currentApiSelected = apiSelected
        ? apiCandidates.find(item => handoffChoiceKey(item) === handoffChoiceKey(apiSelected))
        : null;
      if (!currentSelected || (apiSelected && !currentApiSelected)) return { ok: false, error: "CANDIDATE_MISMATCH" };
      if (auto) {
        const decision = autoDeliveryDecision({ unlocked: true, candidates, grants: await getAppGrants(), appId: currentHandoff.appId,
          purpose: currentHandoff.purpose, appIdentity: currentHandoff.appIdentity, times: await autoDeliveryTimes(), now: now() });
        if (!decision.auto || handoffChoiceKey(decision.candidate) !== handoffChoiceKey(currentSelected)) return { ok: false, error: "CANDIDATE_MISMATCH" };
      } else if (JSON.stringify(currentSelected) !== JSON.stringify(selected) ||
          JSON.stringify(currentApiSelected) !== JSON.stringify(apiSelected)) {
        // A person's approval is for exactly what was displayed. If the entry changed while this
        // request waited for the slot, require a fresh review instead of delivering a new value.
        return { ok: false, error: "CANDIDATE_MISMATCH" };
      }
      handoff = currentHandoff;
      selected = currentSelected;
      apiSelected = currentApiSelected;
      if (!await hasRoom(APP_DELIVERY_LOGS_KEY, validateDeliveryLog) ||
          (saveGrant && !await hasRoom(APP_GRANT_PROPOSALS_KEY, validateGrantProposal))) return { ok: false, error: "EXTENSION_QUEUE_FULL" };
      if (handoff.purpose === ROTATION_PURPOSE) {
        const active = new Set([...(await stagedRecords()), ...(await durableRecords())].map(record => record.handoffId));
        if (active.size >= MAX_ROTATION_RECORDS) return { ok: false, error: "EXTENSION_QUEUE_FULL" };
      }
      if (auto) {
        const pending = await storedHandoffs();
        await storage.set({ [HANDOFF_PENDING_KEY]: pending.map(item => item.handoffId === handoff.handoffId ? { ...item, autoDelivering: true } : item) });
        if (trackRate) await localStorageArea.set({ [AUTO_DELIVERY_TIMES_KEY]: recordAutoDelivery(await autoDeliveryTimes(), handoff.appId, now()) });
      }
      const result = await deliverWithRoom(handoff, selected, apiSelected, auto);
      if (result.ok && saveGrant) await stageGrantProposal(handoff, selected);
      return result;
    });
  }

  async function deliverWithRoom(handoff, selected, apiSelected, auto) {
    const handoffId = handoff.handoffId;
    const rotation = handoff.purpose === ROTATION_PURPOSE;
    // Without protocol 2 the app would receive the ID and the password unencrypted.
    if (handoff.deliveryProtocol !== 2) {
      await postHandoffResult(handoff, { status: "denied" }).catch(() => undefined);
      await recordDelivery({ handoff, selected, auto, result: "FAILED" });
      await consumeHandoff(handoffId);
      return { ok: false, error: "DELIVERY_PROTOCOL_MISMATCH" };
    }
    let grant;
    try {
      const response = await requestDeliveryGrant(handoff);
      grant = await response.json();
    } catch (error) {
      await consumeHandoff(handoffId);
      return { ok: false, error: error?.message === "DELIVERY_PROTOCOL_MISMATCH" ? "DELIVERY_PROTOCOL_MISMATCH" : "INTERNAL_ERROR" };
    }
    const executionToken = grant?.executionToken;
    if (typeof executionToken !== "string" || !TOKEN_43.test(executionToken) || !isValidIntegrationToken(grant.deliverKeyB64) || !isLoopbackDeliverUrl(grant.deliverUrl)) {
      await consumeHandoff(handoffId);
      return { ok: false, error: "INTERNAL_ERROR" };
    }
    if (grant.deliveryProtocol !== handoff.deliveryProtocol) {
      await postHandoffResult(handoff, { status: "failed", executionToken, errorCode: "DELIVER_REJECTED" }).catch(() => undefined);
      await consumeHandoff(handoffId);
      return { ok: false, error: "DELIVERY_PROTOCOL_MISMATCH" };
    }
    // The deliver key lives in storage.session only while this delivery is in flight (hard cap 15 min), never in local storage.
    await storage.set({ [HANDOFF_GRANT_KEY]: { handoffId, deliverUrl: grant.deliverUrl, deliverKeyB64: grant.deliverKeyB64, expiresAt: Math.min(handoff.expiresAt, now() + HANDOFF_GRANT_MS) } });
    const fail = async (errorCode, { mayHaveArrived = false, neverStaged = false } = {}) => {
      await postHandoffResult(handoff, { status: "failed", executionToken, errorCode }).catch(() => undefined);
      // Drop the generated value only when the app certainly does not hold it. After a lost answer the app may
      // already have changed the mailbox, so the record stays and ends as an unresolved one a person is shown.
      if (rotation && !mayHaveArrived && !neverStaged) await unstageRotation(handoffId);
      await recordDelivery({ handoff, selected, auto, result: "FAILED" });
      await consumeHandoff(handoffId);
      return { ok: false, error: errorCode };
    };
    if (!Number.isSafeInteger(grant.expiresAt) || grant.expiresAt <= now()) {
      return fail("DELIVER_REJECTED");
    }
    // Generate the new value and stage it *before* delivering, so a worker that dies mid-flight
    // leaves a record to reconcile instead of a value only Mail-Thunder knows.
    const newPassword = rotation ? generateMailboxPassword() : null;
    if (rotation) {
      try {
        await stageRotation(stageRotationRecord({
          handoffId, credentialId: selected.credential.id, credentialPath: selected.credential.path, targetSpace: selected.credential.space, newPassword, stagedAt: now(),
        }));
      } catch {
        // Nothing was sent yet, so the mailbox keeps its password. Going on could leave a value nobody holds.
        return fail("INTERNAL_ERROR", { neverStaged: true });
      }
    }
    const bodyText = JSON.stringify(handoffDeliveryBody({
      purpose: handoff.purpose, requestId: handoff.requestId, handoffId, selected, apiSelected, newPassword,
    }));
    const timestamp = now();
    let delivered;
    let sending = false;
    let protectedDelivery;
    try {
      protectedDelivery = await protectHandoffDelivery(grant.deliverKeyB64, handoff, timestamp, bodyText);
      const headers = { "Content-Type": "application/json", "X-KV-App": handoff.appId, "X-KV-Handoff": handoffId,
        "X-KV-Request": handoff.requestId, "X-KV-Delivery-Protocol": "2" };
      const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), 5000);
      try {
        sending = true;
        delivered = await fetchImplementation(grant.deliverUrl, {
          method: "POST", redirect: "error", cache: "no-store", credentials: "omit", signal: controller.signal,
          headers,
          body: protectedDelivery.body,
        });
      } finally { clearTimeout(timer); }
    } catch { return fail("DELIVER_UNREACHABLE", { mayHaveArrived: sending }); }
    let accepted = false;
    // A 4xx answer is the app's own refusal; anything else decides nothing.
    const refused = delivered.status >= 400 && delivered.status < 500;
    try {
      if (delivered.ok) {
        const reply = await delivered.json();
        accepted = await protectedDelivery.verifyReceipt(reply);
      }
    } catch { accepted = false; }
    if (!accepted) return fail("DELIVER_REJECTED", { mayHaveArrived: !refused });
    await postHandoffResult(handoff, { status: "delivered", executionToken }).catch(() => undefined);
    await recordDelivery({ handoff, selected, auto, result: "DELIVERED" });
    await consumeHandoff(handoffId);
    return { ok: true };
  }

  return { storedHandoffs, updateBadge, pollAppHandoffs, handoffContext, denyAppHandoff, approveAppHandoff, clearApprovalSnapshots, failStoredHandoffs,
    pollRotations: () => withRecordLock(pollRotations), rotationRecords: () => withRecordLock(rotationRecords),
    ackRotationRecords: receipts => withRecordLock(() => ackRotationRecords(receipts)), grantRecords, ackGrantRecords };
}
