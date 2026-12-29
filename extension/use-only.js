// use_only on the browser: the extension is the recipient device. It holds an ECDH P-256 key that
// JavaScript cannot export, gets opaque capsules (sealed to that key) from the PWA, and opens one only when a
// person presses fill on a page whose origin is exactly one the Owner allowed. The PWA never sees the value.
// Must stay aligned with src/core/useOnlyCapsule.ts and broker/src/fill-crypto.ts.

export const USE_ONLY_ALGORITHM = "ECDH-P256+HKDF-SHA256+AES-256-GCM";
const HKDF_INFO = new TextEncoder().encode("key-vault-use-only-v1");
const CATALOG_HKDF_INFO = new TextEncoder().encode("key-vault-use-only-catalog-v1");
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const B64URL = /^[A-Za-z0-9_-]+$/u;
const MAX_ITEMS = 500;

function b64url(bytes) {
  let bin = "";
  for (const byte of new Uint8Array(bytes)) bin += String.fromCharCode(byte);
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function fromB64url(value) {
  if (typeof value !== "string" || !B64URL.test(value)) throw new Error("INVALID_CAPSULE");
  const padded = value.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (value.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (ch) => ch.charCodeAt(0));
}

function aad(capsule, allowedOrigins) {
  return new TextEncoder().encode(JSON.stringify([
    1, capsule.share_id, capsule.entry_ref, capsule.recipient_device_id, capsule.device_fill_key_id,
    capsule.capsule_revision, allowedOrigins,
  ]));
}

/** A new device fill key. The private half is non-extractable: it can be stored in IndexedDB and used, never read. */
export async function generateFillKeyPair() {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const raw = await crypto.subtle.exportKey("raw", pair.publicKey);
  return { deviceFillKeyId: crypto.randomUUID(), privateKey: pair.privateKey, publicKeyBase64url: b64url(raw) };
}

export async function openUseOnlyCapsuleWeb(capsule, privateKey, allowedOrigins) {
  const parsed = await openEnvelope(capsule, privateKey, aad(capsule, allowedOrigins), HKDF_INFO);
  if (!parsed || !Array.isArray(parsed.fields)) throw new Error("INVALID_CAPSULE");
  return parsed;
}

export async function openUseOnlyCatalogWeb(envelope, privateKey, expected) {
  const { share_id, entry_ref, recipient_device_id, device_fill_key_id, key_generation, catalog_revision } = expected;
  if (!envelope || envelope.share_id !== share_id || envelope.entry_ref !== entry_ref ||
    envelope.recipient_device_id !== recipient_device_id || envelope.device_fill_key_id !== device_fill_key_id ||
    envelope.key_generation !== key_generation || envelope.catalog_revision !== catalog_revision) {
    throw new Error("INVALID_CAPSULE");
  }
  const context = new TextEncoder().encode(JSON.stringify([
    1, share_id, entry_ref, recipient_device_id, device_fill_key_id, key_generation, catalog_revision,
  ]));
  const data = await openEnvelope(envelope, privateKey, context, CATALOG_HKDF_INFO);
  if (!data || typeof data.display_title !== "string" || typeof data.category_path !== "string" ||
    !Array.isArray(data.allowed_origins) || data.allowed_origins.some((origin) => typeof origin !== "string" || httpsOrigin(origin) === null)) {
    throw new Error("INVALID_CAPSULE");
  }
  return { display_title: data.display_title, category_path: data.category_path, allowed_origins: data.allowed_origins };
}

async function openEnvelope(capsule, privateKey, additionalData, info) {
  if (!capsule || capsule.schema_version !== 1 || capsule.algorithm !== USE_ONLY_ALGORITHM) throw new Error("INVALID_CAPSULE");
  const ciphertext = fromB64url(capsule.ciphertext);
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", ciphertext))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  if (digest !== capsule.ciphertext_sha256 || ciphertext.length < 16) throw new Error("INVALID_CAPSULE");
  const senderRaw = fromB64url(capsule.sender_public_key);
  const salt = fromB64url(capsule.salt);
  const nonce = fromB64url(capsule.nonce);
  if (senderRaw.length !== 65 || senderRaw[0] !== 0x04 || salt.length !== 32 || nonce.length !== 12) throw new Error("INVALID_CAPSULE");
  let body;
  try {
    const sender = await crypto.subtle.importKey("raw", senderRaw, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: sender }, privateKey, 256);
    const hkdf = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
    const wrap = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, hkdf, 256);
    const aes = await crypto.subtle.importKey("raw", wrap, "AES-GCM", false, ["decrypt"]);
    body = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData, tagLength: 128 }, aes, ciphertext));
  } catch {
    throw new Error("INVALID_CAPSULE");
  }
  try {
    return JSON.parse(new TextDecoder().decode(body));
  } finally {
    body.fill(0);
  }
}

function httpsOrigin(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.origin === value && !url.username && !url.password ? value : null;
  } catch {
    return null;
  }
}

function validateCapsuleShape(capsule) {
  if (!capsule || typeof capsule !== "object" || Array.isArray(capsule)) return null;
  const keys = ["schema_version", "share_id", "entry_ref", "recipient_device_id", "device_fill_key_id", "capsule_revision",
    "algorithm", "sender_public_key", "salt", "nonce", "ciphertext", "ciphertext_sha256"];
  const out = {};
  for (const key of keys) out[key] = capsule[key];
  if (out.schema_version !== 1 || out.algorithm !== USE_ONLY_ALGORITHM || !Number.isSafeInteger(out.capsule_revision)) return null;
  for (const key of ["share_id", "entry_ref", "recipient_device_id", "device_fill_key_id"]) if (typeof out[key] !== "string" || !UUID.test(out[key])) return null;
  for (const key of ["sender_public_key", "salt", "nonce", "ciphertext"]) if (typeof out[key] !== "string" || !B64URL.test(out[key]) || out[key].length > 20_000) return null;
  if (typeof out.ciphertext_sha256 !== "string" || !/^[0-9a-f]{64}$/u.test(out.ciphertext_sha256)) return null;
  return out;
}

/** Keeps only well-formed rows, copying the known fields (titles, origins, the opaque capsule) and nothing else. */
export function validateUseOnlyItems(items) {
  if (!Array.isArray(items)) return [];
  const valid = [];
  for (const value of items.slice(0, MAX_ITEMS)) {
    if (!value || typeof value !== "object") continue;
    const catalog = value.catalog;
    if (!catalog || typeof catalog !== "object") continue;
    if (typeof catalog.share_id !== "string" || !UUID.test(catalog.share_id) || typeof catalog.entry_ref !== "string" || !UUID.test(catalog.entry_ref)) continue;
    if (typeof catalog.display_title !== "string" || catalog.display_title.length > 500 || typeof catalog.category_path !== "string" || catalog.category_path.length > 1000) continue;
    if (!Array.isArray(catalog.allowed_origins) || catalog.allowed_origins.length === 0 || catalog.allowed_origins.length > 20) continue;
    const origins = catalog.allowed_origins.map(httpsOrigin);
    if (origins.some((origin) => origin === null)) continue;
    if (typeof catalog.usable !== "boolean" || !Number.isSafeInteger(value.revision)) continue;
    const capsule = validateCapsuleShape(value.capsule);
    if (!capsule) continue;
    valid.push({
      catalog: { share_id: catalog.share_id, entry_ref: catalog.entry_ref, display_title: catalog.display_title,
        category_path: catalog.category_path, allowed_origins: origins, usable: catalog.usable },
      revision: value.revision,
      capsule,
    });
  }
  return valid;
}

/** Rows offered on this page: usable, and the page's origin is exactly one of the allowed origins. */
export function useOnlyCandidates(items, pageUrl) {
  let origin;
  try { origin = new URL(pageUrl).origin; } catch { return []; }
  return items.filter((item) => item.catalog.usable && item.catalog.allowed_origins.includes(origin))
    .map((item) => ({ entryRef: item.catalog.entry_ref, title: item.catalog.display_title, path: item.catalog.category_path }));
}

/** Same refusals as the desktop fill host: the capsule must be for this share, this device key and the current revision. */
export function checkUseOnlyCapsule(item, deviceFillKeyId) {
  const capsule = item.capsule;
  if (capsule.share_id !== item.catalog.share_id || capsule.entry_ref !== item.catalog.entry_ref ||
    capsule.device_fill_key_id !== deviceFillKeyId || capsule.capsule_revision !== item.revision) return "CAPSULE_NOT_READY";
  return null;
}
