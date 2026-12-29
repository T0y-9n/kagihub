import { fromBase64Url, toBase64Url } from "./password-capture-encoding.js";

const CONTEXT = "key-vault-password-capture-buffer:v1";

function additionalData(candidate) {
  return new TextEncoder().encode(`${CONTEXT}:${candidate.id}:${candidate.origin}:${candidate.tabId}:${candidate.documentId}:${candidate.vaultBinding}:${candidate.expiresAt}`);
}

function validCandidate(candidate, now) {
  if (!candidate || typeof candidate !== "object" || typeof candidate.id !== "string" || !candidate.id || candidate.id.length > 128 ||
    typeof candidate.origin !== "string" || !Number.isSafeInteger(candidate.tabId) || candidate.tabId < 0 ||
    typeof candidate.documentId !== "string" || !candidate.documentId || candidate.documentId.length > 256 ||
    typeof candidate.username !== "string" || candidate.username.length > 512 ||
    typeof candidate.password !== "string" || candidate.password.length < 1 || candidate.password.length > 10_000 ||
    typeof candidate.vaultBinding !== "string" || !/^[A-Za-z0-9_-]{43}$/u.test(candidate.vaultBinding) ||
    (candidate.passwordKind !== "current" && candidate.passwordKind !== "new") ||
    !Number.isFinite(candidate.capturedAt) || !Number.isFinite(candidate.expiresAt) || candidate.expiresAt <= now ||
    candidate.capturedAt <= 0 || candidate.capturedAt > now + 2_000 || candidate.expiresAt <= candidate.capturedAt ||
    candidate.expiresAt - candidate.capturedAt > 10 * 60 * 1000) return false;
  try {
    const origin = new URL(candidate.origin);
    return origin.protocol === "https:" && origin.origin === candidate.origin && !origin.username && !origin.password;
  } catch { return false; }
}

function validVaultBinding(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{43}$/u.test(value);
}

export function hasPasswordCaptureQueueCandidate(queue, candidateId, sessionId, now = Date.now()) {
  return Array.isArray(queue) && typeof candidateId === "string" && typeof sessionId === "string" &&
    queue.some(item => item?.id === candidateId && item.sessionId === sessionId &&
      Number.isFinite(item.expiresAt) && item.expiresAt > now);
}

export function isPasswordCaptureVaultTab(tab, appOrigin) {
  if (typeof tab?.url !== "string" || typeof appOrigin !== "string") return false;
  try {
    const app = new URL(appOrigin);
    const current = new URL(tab.url);
    const pending = new URL(typeof tab.pendingUrl === "string" && tab.pendingUrl ? tab.pendingUrl : tab.url);
    const allowedApp = app.protocol === "https:" ||
      (app.protocol === "http:" && ["localhost", "127.0.0.1"].includes(app.hostname));
    return allowedApp && app.origin === appOrigin && current.protocol === app.protocol && pending.protocol === app.protocol &&
      current.origin === app.origin && pending.origin === app.origin &&
      !current.username && !current.password && !pending.username && !pending.password;
  } catch { return false; }
}

function normalizePasswordCaptureLossNotices(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return {};
  const notices = {};
  for (const [binding, notice] of Object.entries(value)) {
    if (!validVaultBinding(binding) || !notice || typeof notice !== "object" || notice.vaultBinding !== binding ||
      typeof notice.id !== "string" || !notice.id || notice.id.length > 128) continue;
    const discardedCount = Number.isSafeInteger(notice.discardedCount) && notice.discardedCount > 0 ? notice.discardedCount : 0;
    const lostLockedCount = Number.isSafeInteger(notice.lostLockedCount) && notice.lostLockedCount > 0 ? notice.lostLockedCount : 0;
    if (discardedCount || lostLockedCount) notices[binding] = { id: notice.id, vaultBinding: binding, discardedCount, lostLockedCount };
  }
  return notices;
}

export function recordPasswordCaptureLossNotice(value, vaultBinding, counts, notificationId) {
  const notices = normalizePasswordCaptureLossNotices(value);
  if (!validVaultBinding(vaultBinding) || typeof notificationId !== "string" || !notificationId || notificationId.length > 128 ||
    !counts || typeof counts !== "object") return notices;
  const discardedCount = counts.discardedCount ?? 0;
  const lostLockedCount = counts.lostLockedCount ?? 0;
  if (![discardedCount, lostLockedCount].every(count => Number.isSafeInteger(count) && count >= 0) ||
    (discardedCount === 0 && lostLockedCount === 0)) return notices;
  const current = notices[vaultBinding];
  notices[vaultBinding] = {
    id: notificationId,
    vaultBinding,
    discardedCount: Math.min(Number.MAX_SAFE_INTEGER, (current?.discardedCount ?? 0) + discardedCount),
    lostLockedCount: Math.min(Number.MAX_SAFE_INTEGER, (current?.lostLockedCount ?? 0) + lostLockedCount),
  };
  return notices;
}

function activeQueueCandidateKeys(queue, sessions) {
  const sessionsById = new Map((Array.isArray(sessions) ? sessions : [])
    .filter(session => typeof session?.id === "string" && session.id && validVaultBinding(session.vaultBinding))
    .map(session => [session.id, session.vaultBinding]));
  const keys = new Map();
  for (const item of Array.isArray(queue) ? queue : []) {
    const binding = sessionsById.get(item?.sessionId);
    if (!binding || typeof item?.id !== "string" || !item.id || item.id.length > 128) continue;
    keys.set(`${binding}:${item.id}`, binding);
  }
  return keys;
}

function lockedQueueCandidateKeys(queue) {
  const keys = new Map();
  for (const item of Array.isArray(queue) ? queue : []) {
    if (!validVaultBinding(item?.vaultBinding) || typeof item.id !== "string" || !item.id || item.id.length > 128) continue;
    keys.set(`${item.vaultBinding}:${item.id}`, item.vaultBinding);
  }
  return keys;
}

export function collectPasswordCaptureQueueLossNotices(value, activeQueueBefore, activeQueueAfter,
  activeSessionsBefore, activeSessionsAfter, lockedQueueBefore, lockedQueueAfter, createId = () => crypto.randomUUID()) {
  let notices = normalizePasswordCaptureLossNotices(value);
  const activeBefore = activeQueueCandidateKeys(activeQueueBefore, activeSessionsBefore);
  const available = new Set([
    ...activeQueueCandidateKeys(activeQueueAfter, activeSessionsAfter).keys(),
    ...lockedQueueCandidateKeys(lockedQueueAfter).keys(),
  ]);
  const countsByVault = new Map();
  const addLoss = (key, binding, kind) => {
    let counts = countsByVault.get(binding);
    if (!counts) countsByVault.set(binding, counts = { discarded: new Set(), lostLocked: new Set() });
    counts[kind].add(key);
  };

  for (const [key, binding] of activeBefore) {
    if (!available.has(key)) addLoss(key, binding, "discarded");
  }
  for (const [key, binding] of lockedQueueCandidateKeys(lockedQueueBefore)) {
    if (!available.has(key) && !activeBefore.has(key)) addLoss(key, binding, "lostLocked");
  }

  for (const [binding, counts] of countsByVault) {
    notices = recordPasswordCaptureLossNotice(notices, binding, {
      discardedCount: counts.discarded.size,
      lostLockedCount: counts.lostLocked.size,
    }, createId());
  }
  return notices;
}

export function collectPasswordCaptureStartupLossNotices(value, lockedQueue, activeQueue, activeSession, vaultSessionLive,
  _now = Date.now(), createId = () => crypto.randomUUID()) {
  const activeAfter = vaultSessionLive ? activeQueue : [];
  const sessionsAfter = vaultSessionLive && activeSession ? [activeSession] : [];
  return collectPasswordCaptureQueueLossNotices(value, activeQueue, activeAfter,
    activeSession ? [activeSession] : [], sessionsAfter, lockedQueue, [], createId);
}

export function readPasswordCaptureLossNotice(value, vaultBinding) {
  if (!validVaultBinding(vaultBinding)) return null;
  const notice = normalizePasswordCaptureLossNotices(value)[vaultBinding];
  return notice ? { ...notice } : null;
}

export function acknowledgePasswordCaptureLossNotice(value, vaultBinding, notificationId) {
  const notices = normalizePasswordCaptureLossNotices(value);
  if (!validVaultBinding(vaultBinding) || typeof notificationId !== "string" || notices[vaultBinding]?.id !== notificationId) return notices;
  delete notices[vaultBinding];
  return notices;
}

export async function createPasswordCaptureBufferKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function encryptLockedPasswordCapture(candidate, key, now = Date.now()) {
  if (!key || !validCandidate(candidate, now)) throw new TypeError("INVALID_CAPTURE_BUFFER");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: additionalData(candidate), tagLength: 128 },
    key,
    new TextEncoder().encode(JSON.stringify(candidate)),
  );
  return {
    version: 1, id: candidate.id, origin: candidate.origin, tabId: candidate.tabId,
    documentId: candidate.documentId, vaultBinding: candidate.vaultBinding,
    capturedAt: candidate.capturedAt, expiresAt: candidate.expiresAt,
    iv: toBase64Url(iv), ciphertext: toBase64Url(new Uint8Array(ciphertext)),
  };
}

export async function decryptLockedPasswordCapture(envelope, key, now = Date.now()) {
  if (!envelope || envelope.version !== 1 || typeof envelope.id !== "string" || !envelope.id || envelope.id.length > 128 ||
    typeof envelope.origin !== "string" || !Number.isSafeInteger(envelope.tabId) || envelope.tabId < 0 ||
    typeof envelope.documentId !== "string" || !envelope.documentId || envelope.documentId.length > 256 ||
    typeof envelope.vaultBinding !== "string" || !/^[A-Za-z0-9_-]{43}$/u.test(envelope.vaultBinding) ||
    !Number.isFinite(envelope.capturedAt) || !Number.isFinite(envelope.expiresAt) || envelope.expiresAt <= now ||
    typeof envelope.iv !== "string" || !/^[A-Za-z0-9_-]{16}$/u.test(envelope.iv) ||
    typeof envelope.ciphertext !== "string" || !/^[A-Za-z0-9_-]{22,100000}$/u.test(envelope.ciphertext)) throw new TypeError("INVALID_CAPTURE_BUFFER");
  const binding = { id: envelope.id, origin: envelope.origin, tabId: envelope.tabId,
    documentId: envelope.documentId, vaultBinding: envelope.vaultBinding, expiresAt: envelope.expiresAt };
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64Url(envelope.iv, "INVALID_CAPTURE_BUFFER"), additionalData: additionalData(binding), tagLength: 128 },
    key,
    fromBase64Url(envelope.ciphertext, "INVALID_CAPTURE_BUFFER"),
  );
  const candidate = JSON.parse(new TextDecoder().decode(plaintext));
  if (!validCandidate(candidate, now) || candidate.id !== envelope.id || candidate.origin !== envelope.origin ||
    candidate.tabId !== envelope.tabId || candidate.documentId !== envelope.documentId || candidate.vaultBinding !== envelope.vaultBinding ||
    candidate.capturedAt !== envelope.capturedAt || candidate.expiresAt !== envelope.expiresAt) throw new TypeError("INVALID_CAPTURE_BUFFER");
  return candidate;
}
