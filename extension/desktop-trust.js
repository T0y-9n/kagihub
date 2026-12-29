// How the browser extension and the desktop app recognise each other (shared by both; the app imports this file).
//
// The unlock travels through a native host and two short-lived files that any program of the same Windows user can
// write. So the desktop signs every answer, the extension keeps the desktop's public key from the moment the person
// connected the two, and only an answer that is signed by that key, for this very request, and still in time is used.
//
// The first connection has no key to compare with. Both screens then show a six-digit number made from both public
// keys and a fresh random value from each side. The extension first sends its random value sealed (a hash), gets the
// desktop's value, and only then opens its own: nobody in between can search for keys that give a matching number.

const B64URL = /^[A-Za-z0-9_-]{16,200}$/u;
const SIGNING = { name: "ECDSA", namedCurve: "P-256" };
const SIGNATURE = { name: "ECDSA", hash: "SHA-256" };
const CAPSULE_FIELDS = ["schema_version", "share_id", "entry_ref", "recipient_device_id", "device_fill_key_id", "capsule_revision",
  "algorithm", "sender_public_key", "salt", "nonce", "ciphertext", "ciphertext_sha256"];

function toB64url(bytes) {
  let text = "";
  for (const byte of new Uint8Array(bytes)) text += String.fromCharCode(byte);
  return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function fromB64url(value) {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (value.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}

/** JSON keeps the parts apart, so two different lists never give the same bytes. */
function bytesOf(...parts) {
  return new TextEncoder().encode(JSON.stringify(parts));
}

export function isToken(value) {
  return typeof value === "string" && B64URL.test(value);
}

/** 32 random bytes: a request's own number, or one side's part of the six-digit number. */
export function randomToken() {
  return toB64url(crypto.getRandomValues(new Uint8Array(32)));
}

/** The desktop's signing key in the form kept inside the encrypted vault settings. */
export async function createDesktopSigningKey() {
  const pair = await crypto.subtle.generateKey(SIGNING, true, ["sign", "verify"]);
  return {
    publicKey: toB64url(await crypto.subtle.exportKey("raw", pair.publicKey)),
    pkcs8: toB64url(await crypto.subtle.exportKey("pkcs8", pair.privateKey)),
  };
}

export function importDesktopSigningKey(stored) {
  return crypto.subtle.importKey("pkcs8", fromB64url(stored.pkcs8), SIGNING, false, ["sign"]);
}

function signedBytes(request, answer) {
  const capsule = answer.capsule ? CAPSULE_FIELDS.map((name) => answer.capsule[name] ?? null) : null;
  return bytesOf("key-vault-desktop-answer-v1", request.step, request.challenge, request.device_fill_key_id, request.public_key_base64url,
    answer.status, answer.expires_at, answer.app_public_key, answer.app_nonce ?? null, capsule);
}

export async function signDesktopAnswer(request, answer, key) {
  const complete = { ...answer, app_public_key: key.publicKey };
  return { ...complete, signature: toB64url(await crypto.subtle.sign(SIGNATURE, key.privateKey, signedBytes(request, complete))) };
}

/** Returns the answer when `appPublicKey` signed it for this request and its time has not run out; throws otherwise. */
export async function verifyDesktopAnswer(request, answer, appPublicKey, now = Date.now()) {
  let genuine = false;
  if (answer && isToken(answer.signature) && isToken(appPublicKey) && answer.app_public_key === appPublicKey &&
    Number.isSafeInteger(answer.expires_at) && answer.expires_at > now) {
    try {
      const key = await crypto.subtle.importKey("raw", fromB64url(appPublicKey), SIGNING, false, ["verify"]);
      genuine = await crypto.subtle.verify(SIGNATURE, key, fromB64url(answer.signature), signedBytes(request, answer));
    } catch { /* a malformed key or signature is refused below */ }
  }
  if (!genuine) throw new Error("DESKTOP_ANSWER_UNTRUSTED");
  return answer;
}

/** The seal over the extension's random value, sent before the desktop's value is known. */
export async function pairingCommitment(request, extensionNonce) {
  return toB64url(await crypto.subtle.digest("SHA-256",
    bytesOf("key-vault-desktop-pairing-seal-v1", request.device_fill_key_id, request.public_key_base64url, extensionNonce)));
}

/** The six digits both screens show. */
export async function pairingCode({ request, appPublicKey, extensionNonce, appNonce }) {
  const digest = new DataView(await crypto.subtle.digest("SHA-256", bytesOf("key-vault-desktop-pairing-number-v1",
    request.device_fill_key_id, request.public_key_base64url, appPublicKey, extensionNonce, appNonce)));
  return String(digest.getBigUint64(0) % 1_000_000n).padStart(6, "0");
}

/** "123456" is read as "123 456". */
export function readableCode(code) {
  return `${code.slice(0, 3)} ${code.slice(3)}`;
}
