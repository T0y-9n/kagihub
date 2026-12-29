// RFC 6238 TOTP inside the extension. The seed arrives from the unlocked PWA as a
// canonical otpauth://totp URI in chrome.storage.session, and the generated code
// goes straight into the approved page field. Nothing here reaches the broker.

export const TOTP_LIMITS = Object.freeze({ minPeriod: 15, maxPeriod: 120, minSecretBytes: 10, maxSecretBytes: 128 });

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
// Steam encoder and public vectors: KeePassXC 2bc4c186808a877226d3ec5bc1ed247d0dccc70e, src/core/Totp.cpp and tests/TestTotp.cpp.
const STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY";
const HASH_NAMES = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };

export function base32Decode(value) {
  const cleaned = String(value).toUpperCase().replace(/[\s-]/gu, "").replace(/=+$/u, "");
  if (cleaned.length === 0) throw new Error("TOTP_SECRET_EMPTY");
  const bytes = [];
  let bits = 0; let buffer = 0;
  for (const character of cleaned) {
    const index = BASE32_ALPHABET.indexOf(character);
    if (index < 0) throw new Error("TOTP_SECRET_NOT_BASE32");
    buffer = (buffer << 5) | index; bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((buffer >>> bits) & 0xff); }
  }
  return new Uint8Array(bytes);
}

export function parseOtpAuthUri(uri) {
  let parsed;
  try { parsed = new URL(String(uri).trim()); } catch { throw new Error("TOTP_URI_INVALID"); }
  if (parsed.protocol !== "otpauth:" || parsed.host.toLowerCase() !== "totp") throw new Error("TOTP_URI_UNSUPPORTED");
  const params = parsed.searchParams;
  const secretRaw = params.get("secret");
  if (!secretRaw) throw new Error("TOTP_SECRET_EMPTY");
  const decoded = base32Decode(secretRaw);
  if (decoded.length < TOTP_LIMITS.minSecretBytes || decoded.length > TOTP_LIMITS.maxSecretBytes) throw new Error("TOTP_SECRET_LENGTH");
  const algorithm = (params.get("algorithm") ?? "SHA1").toUpperCase().replace(/-/gu, "");
  if (!(algorithm in HASH_NAMES)) throw new Error("TOTP_ALGORITHM");
  const encoder = (params.get("encoder") ?? "").toLowerCase();
  if (encoder !== "" && encoder !== "steam") throw new Error("TOTP_ENCODER");
  const digitsRaw = params.get("digits") ?? (encoder === "steam" ? "5" : "6");
  if (encoder === "steam" ? digitsRaw !== "5" : digitsRaw !== "6" && digitsRaw !== "7" && digitsRaw !== "8") throw new Error("TOTP_DIGITS");
  const periodRaw = params.get("period") ?? "30";
  if (!/^[1-9][0-9]{0,2}$/u.test(periodRaw)) throw new Error("TOTP_PERIOD");
  const period = Number(periodRaw);
  if (period < TOTP_LIMITS.minPeriod || period > TOTP_LIMITS.maxPeriod) throw new Error("TOTP_PERIOD");
  if (encoder === "steam" && (algorithm !== "SHA1" || period !== 30)) throw new Error("TOTP_STEAM_SETTINGS");
  return { secret: decoded, algorithm, digits: Number(digitsRaw), period, ...(encoder ? { encoder } : {}) };
}

export function isValidOtpAuthUri(value) {
  if (typeof value !== "string" || value === "") return false;
  try { parseOtpAuthUri(value); return true; } catch { return false; }
}

function counterBytes(counter) {
  const bytes = new Uint8Array(8);
  let remaining = counter;
  for (let index = 7; index >= 0; index -= 1) { bytes[index] = remaining % 256; remaining = Math.floor(remaining / 256); }
  return bytes;
}

async function hotpValue(secret, counter, algorithm) {
  if (!Number.isSafeInteger(counter) || counter < 0) throw new Error("HOTP_COUNTER");
  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: HASH_NAMES[algorithm] }, false, ["sign"]);
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBytes(counter)));
  const offset = digest[digest.length - 1] & 0x0f;
  return ((digest[offset] & 0x7f) << 24) | ((digest[offset + 1] & 0xff) << 16) | ((digest[offset + 2] & 0xff) << 8) | (digest[offset + 3] & 0xff);
}

export async function hotp(secret, counter, algorithm, digits) {
  const binary = await hotpValue(secret, counter, algorithm);
  return String(binary % 10 ** digits).padStart(digits, "0");
}

function steamCode(binary) {
  let value = binary; let output = "";
  for (let index = 0; index < 5; index += 1) { output += STEAM_ALPHABET[value % STEAM_ALPHABET.length]; value = Math.floor(value / STEAM_ALPHABET.length); }
  return output;
}

export async function generateTotpCode(uri, nowMs = Date.now()) {
  const config = parseOtpAuthUri(uri);
  const seconds = Math.floor(nowMs / 1000);
  const counter = Math.floor(seconds / config.period);
  const code = config.encoder === "steam"
    ? steamCode(await hotpValue(config.secret, counter, "SHA1"))
    : await hotp(config.secret, counter, config.algorithm, config.digits);
  return { code, remainingSeconds: config.period - (seconds % config.period), period: config.period };
}
