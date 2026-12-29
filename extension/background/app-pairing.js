// ---- Pairing local apps (how a further app obtains a broker token) ----
//
// Why this lives in the extension: the broker has no approval screen. It observes who connects and from which
// executable, and queues the request; showing it to a person for one approval is the extension's part. Once
// approved, the broker creates a token for that app alone, and the app collects it once.
//
// Nothing is approved while locked, as with grants: with the vault closed a person has no basis for deciding who
// may do what. Instead of an approve button, the broker is told that the vault is locked; the app receives LOCKED
// and can ask the person to unlock, which is a different message from asking for approval.
//
// Kept apart from background/handoff.js because it deals with someone else: a handoff gives one secret to a
// registered app, this decides whether an app may register at all. No secret value passes through this file, and
// the token goes from the broker straight to the app after the approval.

import { shortHash } from "../app-grant.js";

/** Pending pairing requests. In session storage, because losing them on lock or browser exit is fine. */
export const PAIRING_PENDING_KEY = "appPairingPending";
const TOKEN_43 = /^[A-Za-z0-9_-]{43}$/;
const APP_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const SHA256_HEX = /^[a-f0-9]{64}$/;
/** How many are shown at once. The broker allows one at a time; this is a second limit on this side. */
const MAX_PENDING_PAIRINGS = 5;

/**
 * Narrows a pending request from the broker to a shape the extension may handle. One without an executable path and
 * hash is dropped: no approval is offered when the person cannot be shown who is asking.
 */
export function validatePendingPairing(value, now = Date.now()) {
  if (!value || typeof value !== "object") return null;
  const { pairingId, appId, displayName, binaryPath, binarySha256, createdAt, expiresAt } = value;
  if (
    typeof pairingId !== "string" || !TOKEN_43.test(pairingId) ||
    typeof appId !== "string" || !APP_ID.test(appId) ||
    typeof displayName !== "string" || displayName.length < 1 || displayName.length > 80 ||
    typeof binaryPath !== "string" || binaryPath.length < 1 || binaryPath.length > 1024 ||
    typeof binarySha256 !== "string" || !SHA256_HEX.test(binarySha256) ||
    typeof createdAt !== "number" || typeof expiresAt !== "number" || expiresAt <= now
  ) return null;
  // The number the app shows. Null when the app cannot show one.
  const code = typeof value.code === "string" && /^[0-9]{6}$/.test(value.code) ? value.code : null;
  return { pairingId, appId, displayName, binaryPath, binarySha256, createdAt, expiresAt, code };
}

/** A paired app as shown to the app and the popup. Holds no secret, not even the token. */
export function validatePairedApp(value) {
  if (!value || typeof value !== "object") return null;
  const { appId, displayName, binaryPath, binarySha256, pairedAt, revokedAt, persisted } = value;
  if (typeof appId !== "string" || !APP_ID.test(appId)) return null;
  if (typeof displayName !== "string" || displayName.length < 1 || displayName.length > 80) return null;
  if (typeof binaryPath !== "string" || binaryPath.length < 1 || binaryPath.length > 1024) return null;
  if (typeof binarySha256 !== "string" || !SHA256_HEX.test(binarySha256)) return null;
  if (typeof pairedAt !== "number") return null;
  return {
    appId, displayName, binaryPath, binarySha256, pairedAt,
    shortHash: shortHash(binarySha256),
    revokedAt: typeof revokedAt === "number" ? revokedAt : null,
    persisted: persisted !== false,
  };
}

/**
 * @param {object} deps
 * @param {(path: string, init?: RequestInit) => Promise<Response>} deps.brokerFetch authenticated loopback broker call
 * @param {() => Promise<object|null>} deps.getLiveSession the unlocked vault session, or null while locked
 * @param {() => Promise<{ aiBrokerEnabled?: boolean }>} deps.getSettings
 * @param {() => Promise<void>} [deps.onChanged] called when the number of pending requests changes (toolbar)
 * @param {chrome.storage.StorageArea} [deps.storage]
 * @param {() => number} [deps.now]
 */
export function createAppPairing({
  brokerFetch, getLiveSession, getSettings, onChanged = async () => undefined,
  storage = chrome.storage.session, now = Date.now,
}) {
  async function stored() {
    const value = await storage.get(PAIRING_PENDING_KEY);
    return Array.isArray(value[PAIRING_PENDING_KEY]) ? value[PAIRING_PENDING_KEY] : [];
  }

  async function postResult(pairingId, status) {
    return brokerFetch(`/v1/apps/pairings/${encodeURIComponent(pairingId)}/result`, { method: "POST", body: JSON.stringify({ status }) });
  }

  /**
   * Takes in the broker's pending requests. While locked they are neither approved nor dropped; the broker is told
   * only that the vault is locked, so that the app can tell "please unlock" apart from "please approve".
   */
  async function pollPairings() {
    const settings = await getSettings();
    if (!settings.aiBrokerEnabled) { await storage.remove(PAIRING_PENDING_KEY); await onChanged(); return []; }
    const response = await brokerFetch("/v1/apps/pairings");
    const result = await response.json();
    const raw = Array.isArray(result.pairings) ? result.pairings : [];
    const pending = raw.map((item) => validatePendingPairing(item, now())).filter(Boolean).slice(0, MAX_PENDING_PAIRINGS);
    const locked = !(await getLiveSession());
    if (locked) {
      for (const item of pending) await postResult(item.pairingId, "locked").catch(() => undefined);
    }
    await storage.set({ [PAIRING_PENDING_KEY]: pending.map((item) => ({ ...item, locked })) });
    await onChanged();
    return pending;
  }

  /** What the popup draws. Only the first 8 digits of the hash, as everywhere else. */
  async function pairingContext() {
    const locked = !(await getLiveSession());
    const pending = (await stored()).map((item) => validatePendingPairing(item, now())).filter(Boolean);
    return {
      ok: true, locked,
      pairings: pending.map((item) => ({
        pairingId: item.pairingId, appId: item.appId, displayName: item.displayName,
        binaryPath: item.binaryPath, shortHash: shortHash(item.binarySha256), expiresAt: item.expiresAt, code: item.code,
      })),
    };
  }

  async function consume(pairingId) {
    await storage.set({ [PAIRING_PENDING_KEY]: (await stored()).filter((item) => item.pairingId !== pairingId) });
    await onChanged();
  }

  /**
   * A person approved once. Nothing is approved while locked; the popup then asks to unlock. After an approval the
   * broker creates a token for that app alone and the app collects it once. The extension never sees the token.
   */
  async function approvePairing(pairingId) {
    const session = await getLiveSession();
    if (!session) return { ok: false, error: "LOCKED" };
    const pairing = (await stored()).find((item) => item.pairingId === pairingId);
    if (!pairing || pairing.expiresAt <= now()) { await consume(pairingId); return { ok: false, error: "EXPIRED" }; }
    try {
      const response = await postResult(pairingId, "approve");
      const result = await response.json();
      await consume(pairingId);
      // persisted=false: the ledger could not be written to disk, so a broker restart needs a new approval. The popup says so.
      return { ok: true, appId: pairing.appId, displayName: pairing.displayName, persisted: result?.persisted !== false };
    } catch {
      return { ok: false, error: "PAIRING_FAILED" };
    }
  }

  async function denyPairing(pairingId) {
    const pairing = (await stored()).find((item) => item.pairingId === pairingId);
    if (!pairing) return { ok: false, error: "EXPIRED" };
    await postResult(pairingId, "denied").catch(() => undefined);
    await consume(pairingId);
    return { ok: true };
  }

  /** The list for the app's delivery history screen. Revoked apps are returned too, as tombstones. */
  async function listPairedApps() {
    try {
      const response = await brokerFetch("/v1/apps/paired");
      const result = await response.json();
      const apps = (Array.isArray(result.apps) ? result.apps : []).map(validatePairedApp).filter(Boolean);
      return { ok: true, apps };
    } catch {
      return { ok: false, error: "BROKER_UNAVAILABLE", apps: [] };
    }
  }

  /** Revokes. The broker advances its epoch, so a token already handed out stops matching at once. */
  async function revokePairedApp(appId) {
    if (typeof appId !== "string" || !APP_ID.test(appId)) return { ok: false, error: "INVALID_APP_ID" };
    try {
      await brokerFetch(`/v1/apps/paired/${encodeURIComponent(appId)}/revoke`, { method: "POST", body: "{}" });
      return { ok: true, appId };
    } catch {
      return { ok: false, error: "BROKER_UNAVAILABLE" };
    }
  }

  /** The number added to the toolbar count. Counted while locked too, because unlocking makes them approvable. */
  async function pendingPairingCount() {
    return (await stored()).filter((item) => validatePendingPairing(item, now())).length;
  }

  return { pollPairings, pairingContext, approvePairing, denyPairing, listPairedApps, revokePairedApp, pendingPairingCount, storedPairings: stored };
}
