// ---- Standing permission (unlocking is the approval) ----
// Pure helpers only: no chrome APIs, no network, no globals. The impure wiring (broker polling, storage,
// delivery) stays in background/handoff.js, so every rule below can be tested against real data.
//
// Why a grant lives inside the vault
//   A grant is stored encrypted as part of the VaultDocument settings, so while the vault is locked nobody can
//   even tell whether an app has one. Automatic delivery while locked is ruled out by the missing key, not by a
//   branch in the code. Every function here expects grants handed over by an unlocked session; it is not called
//   while locked, and `unlocked: false` always falls back to a person's approval if it is.
//
// Why the appId alone is not enough
//   An appId is only what the app says about itself. Without a per-request approval that claim would be the only
//   gate, so the broker records the path and SHA-256 of the executable it observed on the loopback connection and
//   every use is compared with it. A mismatch is shown to a person in the popup. This detects; it does not prevent.

/** A permission unused for 90 days expires, so forgotten ones disappear on their own. */
import { t } from "./i18n.js";

export const APP_GRANT_IDLE_MS = 90 * 24 * 60 * 60 * 1000;
/** Automatic deliveries allowed per appId. Anything beyond falls back to a person's approval, with the reason shown. */
export const AUTO_DELIVERY_LIMITS = Object.freeze({ perMinute: 5, perHour: 20 });
export const MAX_APP_GRANTS = 100;
/** How many records the extension holds until the app writes them to the vault. When full, no new delivery starts. No secrets. */
export const MAX_PENDING_RECORDS = 50;

export const APP_GRANT_PROPOSALS_KEY = "appGrantProposals";
export const APP_DELIVERY_LOGS_KEY = "appDeliveryLogs";
export const AUTO_DELIVERY_TIMES_KEY = "appAutoDeliveryTimes";
/** Lets the toolbar briefly show what was just handed over, so that nothing is delivered silently. */
export const AUTO_DELIVERY_NOTICE_KEY = "appAutoDeliveryNotice";
export const AUTO_DELIVERY_NOTICE_MS = 60 * 1000;

const APP_ID = /^[a-z0-9][a-z0-9-]{0,63}$/u;
const SHA256_HEX = /^[0-9a-f]{64}$/u;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const RESULTS = new Set(["DELIVERED", "FAILED", "DENIED"]);

/**
 * Applies "never choose when it is ambiguous" already at the purpose. Rotation and provisioning make a person pick
 * two items in one approval (the mailbox and the provider's API key), and rotation also generates a new password.
 * Neither is a decision to automate.
 */
/// `site_login` hands one item to one site: it creates no value and offers no second choice, so nothing about the
/// purpose is ambiguous.
///
/// It is still automatic only for an item a person has once approved with "don't ask again", and the other
/// conditions (exactly one candidate, the same executable, within the rate) stay. Listing a purpose here grants nothing.
export const AUTO_DELIVERABLE_PURPOSES = Object.freeze(["mail_account", "site_login", "app_unlock"]);

function normalizePath(value) {
  return typeof value === "string" ? value.replace(/\\/gu, "/").toLowerCase() : "";
}

/** For display. Nobody reads a whole hash, so only the first 8 digits are shown. */
export function shortHash(value) {
  return typeof value === "string" && SHA256_HEX.test(value) ? value.slice(0, 8) : t("不明");
}

/** What the broker observed, as carried by register answers and pending requests. A malformed value counts as not observed. */
export function validateAppIdentity(value) {
  if (!value || typeof value !== "object") return null;
  const { path, sha256 } = value;
  if (typeof path !== "string" || path.length < 1 || path.length > 4096) return null;
  if (typeof sha256 !== "string" || !SHA256_HEX.test(sha256)) return null;
  return { path, sha256 };
}

/**
 * One standing permission, delivered from the vault through an unlocked session. Holds no secret.
 * An empty `purpose` covers the whole entry.
 */
export function validateAppGrant(value) {
  if (!value || typeof value !== "object") return null;
  const { id, appId, appLabel, entryId, entrySpace, purpose, createdAt, createdByDeviceId, lastUsedAt, revokedAt, binaryPath, binarySha256, identityUpdatedAt } = value;
  if (
    typeof id !== "string" || !UUID.test(id) ||
    typeof appId !== "string" || !APP_ID.test(appId) ||
    typeof appLabel !== "string" || appLabel.length < 1 || appLabel.length > 80 ||
    typeof entryId !== "string" || entryId.length < 1 || entryId.length > 100 ||
    (entrySpace !== undefined && entrySpace !== "shared" && entrySpace !== "personal") ||
    (purpose !== undefined && purpose !== null && typeof purpose !== "string") ||
    typeof createdAt !== "string" || Number.isNaN(Date.parse(createdAt)) ||
    typeof createdByDeviceId !== "string" || createdByDeviceId.length > 100 ||
    (lastUsedAt !== undefined && lastUsedAt !== null && (typeof lastUsedAt !== "string" || Number.isNaN(Date.parse(lastUsedAt)))) ||
    (revokedAt !== undefined && revokedAt !== null && (typeof revokedAt !== "string" || Number.isNaN(Date.parse(revokedAt)))) ||
    (binaryPath !== undefined && binaryPath !== null && (typeof binaryPath !== "string" || binaryPath.length > 4096)) ||
    (binarySha256 !== undefined && binarySha256 !== null && (typeof binarySha256 !== "string" || !SHA256_HEX.test(binarySha256))) ||
    (identityUpdatedAt !== undefined && identityUpdatedAt !== null && (typeof identityUpdatedAt !== "string" || Number.isNaN(Date.parse(identityUpdatedAt))))
  ) return null;
  return {
    id, appId, appLabel, entryId, ...(entrySpace ? { entrySpace } : {}), purpose: purpose ?? "", createdAt, createdByDeviceId,
    lastUsedAt: lastUsedAt ?? null, revokedAt: revokedAt ?? null,
    binaryPath: binaryPath ?? null, binarySha256: binarySha256 ?? null, identityUpdatedAt: identityUpdatedAt ?? null,
  };
}

export function validateAppGrants(value) {
  return (Array.isArray(value) ? value : []).map(validateAppGrant).filter(Boolean).slice(0, MAX_APP_GRANTS);
}

/** A revoked permission, or one unused for over 90 days, is not live. The rule lives only here. */
export function grantIsLive(grant, now = Date.now()) {
  if (grant.revokedAt) return false;
  const lastTouched = Date.parse(grant.lastUsedAt ?? grant.createdAt);
  return Number.isFinite(lastTouched) && now - lastTouched < APP_GRANT_IDLE_MS;
}

/**
 * Whether the executable recorded in the grant is the one the broker observes now. Returns `null` when it is the
 * same, otherwise a reason code. `APP_IDENTITY_UNKNOWN` means one side was not observed; that falls back to a
 * person's approval, because nothing is delivered automatically without a confirmed identity.
 */
export function identityMismatch(grant, appIdentity) {
  const observed = validateAppIdentity(appIdentity);
  if (!observed || !grant.binarySha256 || !grant.binaryPath) return "APP_IDENTITY_UNKNOWN";
  if (observed.sha256 !== grant.binarySha256 || normalizePath(observed.path) !== normalizePath(grant.binaryPath)) return "APP_IDENTITY_CHANGED";
  return null;
}

/** The live grant for (appId, entryId, purpose). An old grant without a purpose matches none. */
export function findGrant(grants, { appId, entryId, entrySpace, purpose }, now = Date.now()) {
  if (entrySpace !== "shared" && entrySpace !== "personal") return null;
  return grants.find((grant) => grant.appId === appId && grant.entryId === entryId
    && grant.entrySpace === entrySpace
    && grant.purpose === purpose && grantIsLive(grant, now)) ?? null;
}

/** Automatic deliveries in the last minute and hour. Only times are kept, so neither secrets nor targets remain. */
export function autoDeliveryCounts(times, appId, now = Date.now()) {
  const mine = (Array.isArray(times) ? times : []).filter((item) => item && item.appId === appId && Number.isFinite(item.at));
  return {
    minute: mine.filter((item) => item.at > now - 60_000).length,
    hour: mine.filter((item) => item.at > now - 60 * 60_000).length,
  };
}

export function rateAllows(times, appId, now = Date.now()) {
  const counts = autoDeliveryCounts(times, appId, now);
  return counts.minute < AUTO_DELIVERY_LIMITS.perMinute && counts.hour < AUTO_DELIVERY_LIMITS.perHour;
}

/** Drops records older than an hour: the limits do not need them. */
export function recordAutoDelivery(times, appId, now = Date.now()) {
  const kept = (Array.isArray(times) ? times : []).filter((item) => item && Number.isFinite(item.at) && item.at > now - 60 * 60_000);
  return [...kept, { appId, at: now }].slice(-200);
}

/**
 * Decides whether a delivery may be automatic. The returned `reason` is the key of the popup's message (see errors.js).
 *
 * @param {object} input
 * @param {boolean} input.unlocked false means candidates are not even counted
 * @param {Array<{ credential: { id: string } }>} input.candidates counted while unlocked (always empty when locked)
 * @param {Array<object>} input.grants standing permissions delivered from the vault
 * @param {string} input.appId
 * @param {string} input.purpose
 * @param {object|null} input.appIdentity the executable the broker observed
 * @param {Array<{ appId: string, at: number }>} input.times when automatic deliveries happened
 */
export function autoDeliveryDecision({ unlocked, candidates, grants, appId, purpose, appIdentity, times, now = Date.now() }) {
  // While locked the only thing decided is that the vault is closed. Neither the number of candidates nor the
  // existence of a grant is looked at; they cannot be.
  if (!unlocked) return { auto: false, reason: "LOCKED", grant: null, candidate: null };
  if (!AUTO_DELIVERABLE_PURPOSES.includes(purpose)) return { auto: false, reason: "GRANT_PURPOSE_NOT_ELIGIBLE", grant: null, candidate: null };
  const list = Array.isArray(candidates) ? candidates : [];
  if (list.length === 0) return { auto: false, reason: "NO_CANDIDATE", grant: null, candidate: null };
  const validGrants = validateAppGrants(grants);
  const checked = list.map(candidate => ({
    candidate,
    grant: findGrant(validGrants, { appId, entryId: candidate.credential.id, entrySpace: candidate.credential.space, purpose }, now),
  }));
  const approved = checked.filter(({ grant }) => grant && !identityMismatch(grant, appIdentity));
  if (list.length > 1 && approved.length !== 1) return { auto: false, reason: "MULTIPLE_CANDIDATES", grant: null, candidate: null };
  const { candidate, grant } = approved[0] ?? checked[0];
  if (!grant) return { auto: false, reason: "GRANT_NOT_FOUND", grant: null, candidate };
  const identity = identityMismatch(grant, appIdentity);
  if (identity) return { auto: false, reason: identity, grant, candidate };
  if (!rateAllows(times, appId, now)) return { auto: false, reason: "GRANT_RATE_LIMITED", grant, candidate };
  return { auto: true, reason: "AUTO_DELIVERED", grant, candidate };
}

/**
 * The proposal made only when a person approves in the popup with "don't ask again while unlocked".
 * Only the app can write to the vault, so the extension stops at proposing.
 */
export function grantProposal({ proposalId, appId, appLabel, entryId, entrySpace, purpose, appIdentity, createdAt }) {
  const identity = validateAppIdentity(appIdentity);
  return {
    proposalId, appId, appLabel, entryId, ...(entrySpace ? { entrySpace } : {}), purpose: purpose ?? "",
    binaryPath: identity?.path ?? null, binarySha256: identity?.sha256 ?? null, createdAt,
  };
}

export function validateGrantProposal(value) {
  if (!value || typeof value !== "object") return null;
  const { proposalId, appId, appLabel, entryId, entrySpace, purpose, binaryPath, binarySha256, createdAt } = value;
  if (
    typeof proposalId !== "string" || !UUID.test(proposalId) ||
    typeof appId !== "string" || !APP_ID.test(appId) ||
    typeof appLabel !== "string" || appLabel.length < 1 || appLabel.length > 80 ||
    typeof entryId !== "string" || entryId.length < 1 || entryId.length > 100 ||
    (entrySpace !== undefined && entrySpace !== "shared" && entrySpace !== "personal") ||
    typeof purpose !== "string" || purpose.length > 64 ||
    (binaryPath !== null && (typeof binaryPath !== "string" || binaryPath.length > 4096)) ||
    (binarySha256 !== null && (typeof binarySha256 !== "string" || !SHA256_HEX.test(binarySha256))) ||
    typeof createdAt !== "string" || Number.isNaN(Date.parse(createdAt))
  ) return null;
  return { proposalId, appId, appLabel, entryId, ...(entrySpace ? { entrySpace } : {}), purpose, binaryPath, binarySha256, createdAt };
}

/**
 * One audit record. With no popup shown, this is the only way a person can notice a delivery afterwards.
 * Never holds secret values, passwords, tokens or request bodies; it does not even take them as arguments.
 */
export function deliveryLogRecord({ id, at, deviceId, appId, appLabel, entryId, entrySpace, entryPath, auto, result }) {
  return { id, at, deviceId, appId, appLabel, entryId, ...(entrySpace ? { entrySpace } : {}), entryPath, auto: auto === true, result };
}

export function validateDeliveryLog(value) {
  if (!value || typeof value !== "object") return null;
  const { id, at, deviceId, appId, appLabel, entryId, entrySpace, entryPath, auto, result } = value;
  if (
    typeof id !== "string" || !UUID.test(id) ||
    typeof at !== "string" || Number.isNaN(Date.parse(at)) ||
    typeof deviceId !== "string" || deviceId.length > 100 ||
    typeof appId !== "string" || !APP_ID.test(appId) ||
    typeof appLabel !== "string" || appLabel.length > 80 ||
    typeof entryId !== "string" || entryId.length > 100 ||
    (entrySpace !== undefined && entrySpace !== "shared" && entrySpace !== "personal") ||
    typeof entryPath !== "string" || entryPath.length > 1000 ||
    typeof auto !== "boolean" || typeof result !== "string" || !RESULTS.has(result)
  ) return null;
  return { id, at, deviceId, appId, appLabel, entryId, ...(entrySpace ? { entrySpace } : {}), entryPath, auto, result };
}
