import { fromBase64Url, toBase64Url } from "./password-capture-encoding.js";

const CONTEXT = "key-vault-password-capture:v1";

function liveEnvelope(envelope, session, now) {
  return Boolean(session && envelope &&
    typeof session.id === "string" && session.id.length > 0 && session.id.length <= 128 &&
    typeof envelope.id === "string" && envelope.id.length > 0 && envelope.id.length <= 128 &&
    envelope.sessionId === session.id && Number.isFinite(session.expiresAt) && session.expiresAt > now &&
    Number.isFinite(envelope.expiresAt) && envelope.expiresAt > now && envelope.expiresAt <= session.expiresAt);
}

export function mayDeliverPasswordCapture(envelope, session, selection, now) {
  return Boolean(liveEnvelope(envelope, session, now) && selection &&
    Number.isSafeInteger(envelope.tabId) && envelope.tabId >= 0 && selection.tabId === envelope.tabId &&
    typeof envelope.documentId === "string" && envelope.documentId.length > 0 && envelope.documentId.length <= 256 &&
    selection.documentId === envelope.documentId && selection.candidateId === envelope.id && selection.sessionId === session.id &&
    Number.isFinite(selection.selectedAt) && selection.selectedAt > 0 && selection.selectedAt <= now);
}

export function passwordCaptureReviewMetadata(envelope, session, now) {
  if (!liveEnvelope(envelope, session, now) || typeof envelope.origin !== "string" ||
    envelope.version !== 1 || typeof envelope.ephemeralPublicKey !== "string" || envelope.ephemeralPublicKey.length !== 87 ||
    !/^[A-Za-z0-9_-]{87}$/u.test(envelope.ephemeralPublicKey) || typeof envelope.iv !== "string" ||
    !/^[A-Za-z0-9_-]{16}$/u.test(envelope.iv) || typeof envelope.ciphertext !== "string" ||
    !/^[A-Za-z0-9_-]{22,100000}$/u.test(envelope.ciphertext) ||
    !Number.isSafeInteger(envelope.tabId) || envelope.tabId < 0 ||
    typeof envelope.documentId !== "string" || envelope.documentId.length < 1 || envelope.documentId.length > 256) return null;
  try {
    const url = new URL(envelope.origin);
    if (url.protocol !== "https:" || url.origin !== envelope.origin) return null;
  } catch {
    return null;
  }
  const { id, sessionId, expiresAt, origin } = envelope;
  return { id, sessionId, expiresAt, origin };
}

export function selectedPasswordCapture(item, session, request, now) {
  const metadata = passwordCaptureReviewMetadata(item, session, now);
  if (!metadata || metadata.id !== request.id || metadata.origin !== request.origin ||
    metadata.sessionId !== request.sessionId || !mayDeliverPasswordCapture(item, session, item.reviewSelection, now)) return null;
  const { version, ephemeralPublicKey, iv, ciphertext } = item;
  if (version !== 1 || typeof ephemeralPublicKey !== "string" || typeof iv !== "string" || typeof ciphertext !== "string") return null;
  return { ...metadata, tabId: item.tabId, documentId: item.documentId, version, ephemeralPublicKey, iv, ciphertext };
}

function additionalData(sessionId, candidateId) {
  return new TextEncoder().encode(`${CONTEXT}:${sessionId}:${candidateId}`);
}

export async function encryptPasswordCaptureEnvelope(candidate, publicKeyBase64Url, sessionId) {
  if (!candidate || typeof candidate !== "object" || typeof candidate.id !== "string" || candidate.id.length < 1 || candidate.id.length > 128 ||
    typeof sessionId !== "string" || sessionId.length < 1 || sessionId.length > 128) throw new TypeError("INVALID_CAPTURE");
  const recipientPublicKey = await crypto.subtle.importKey(
    "raw", fromBase64Url(publicKeyBase64Url, "INVALID_ENCODING"), { name: "ECDH", namedCurve: "P-256" }, false, [],
  );
  const ephemeral = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey"]);
  const encryptionKey = await crypto.subtle.deriveKey(
    { name: "ECDH", public: recipientPublicKey }, ephemeral.privateKey,
    { name: "AES-GCM", length: 256 }, false, ["encrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(candidate));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: additionalData(sessionId, candidate.id), tagLength: 128 },
    encryptionKey,
    plaintext,
  );
  const ephemeralPublicKey = await crypto.subtle.exportKey("raw", ephemeral.publicKey);
  return {
    version: 1,
    id: candidate.id,
    sessionId,
    expiresAt: candidate.expiresAt,
    origin: candidate.origin,
    tabId: candidate.tabId,
    documentId: candidate.documentId,
    ephemeralPublicKey: toBase64Url(new Uint8Array(ephemeralPublicKey)),
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ciphertext)),
  };
}
