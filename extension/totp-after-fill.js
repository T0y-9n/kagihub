// "TOTP after fill" (1Password / Bitwarden style): after the extension fills a login whose vault item has a TOTP,
// remember only "credential X was filled on origin O in tab T" for a few minutes, so that the next one-time-code box
// on the same origin can offer the code. The code is generated again when it is used and is never stored here.
// The state lives in chrome.storage.session (memory only) as { [tabId]: record }.
import { classifyAutofillUrl } from "./security.js";

export const TOTP_AFTER_FILL_STORE = "totpAfterFill";
export const TOTP_AFTER_FILL_SETTINGS_STORE = "totpAfterFillSettings";
/** How long a filled login keeps offering its code on the same origin. */
export const TOTP_AFTER_FILL_TTL_MS = 3 * 60_000;
/** How long a copied code may stay on the clipboard (the app's CLIPBOARD_CLEAR_MS). */
export const TOTP_AFTER_FILL_CLEAR_MS = 30_000;
export const TOTP_AFTER_FILL_DEFAULT_SETTINGS = Object.freeze({ copyCode: false });

/** Copying the code is on only when the person explicitly turned it on. */
export function normalizeTotpAfterFillSettings(value) {
  return { copyCode: value?.copyCode === true };
}

function httpsOrigin(url) {
  const policy = classifyAutofillUrl(url);
  return policy.allowed && policy.transport === "https" ? policy.origin : null;
}

function validTabId(tabId) {
  return Number.isSafeInteger(tabId) && tabId >= 0;
}

/** Drops every expired record. */
export function pruneTotpAfterFill(state, now) {
  const next = {};
  for (const [tabId, record] of Object.entries(state ?? {})) {
    if (record && typeof record.expiresAt === "number" && record.expiresAt > now) next[tabId] = record;
  }
  return next;
}

/** Records a fill over HTTPS. Any other page leaves the state unchanged. */
export function rememberTotpAfterFill(state, { tabId, url, credentialId, copyCode }, now) {
  const origin = httpsOrigin(url);
  const current = pruneTotpAfterFill(state, now);
  if (!origin || !validTabId(tabId) || typeof credentialId !== "string" || credentialId === "") return current;
  return { ...current, [tabId]: { origin, credentialId, expiresAt: now + TOTP_AFTER_FILL_TTL_MS, copyCode: copyCode === true, copied: false } };
}

/** The record a top HTTPS document of the same tab and origin may use, or null. */
export function pendingTotpAfterFill(state, { tabId, url, frameId }, now) {
  if (frameId !== 0 || !validTabId(tabId)) return null;
  const origin = httpsOrigin(url);
  const record = pruneTotpAfterFill(state, now)[tabId];
  return origin && record && record.origin === origin ? record : null;
}

export function forgetTotpAfterFill(state, tabId) {
  const next = { ...(state ?? {}) };
  delete next[tabId];
  return next;
}

/** Marks the code of this tab as copied once; the page empties the clipboard at clearAt. */
export function markTotpAfterFillCopied(state, tabId, now) {
  const record = state?.[tabId];
  if (!record) return state ?? {};
  return { ...state, [tabId]: { ...record, copied: true, clearAt: now + TOTP_AFTER_FILL_CLEAR_MS } };
}
