import { validateAutoTypeRules, validateIdpOrigins } from "./auto-type.js";
import { isValidOtpAuthUri } from "./totp.js";
import { validateEquivalentHosts } from "./equivalent-domains.js";

export const DEFAULT_BROKER_URL = "http://127.0.0.1:7341";
export const DEVELOPMENT_APP_ORIGIN_BUILD = "dev-loopback-app-origin";

export function developmentAppOriginsEnabled() {
  return globalThis.chrome?.runtime?.getManifest?.().version_name === DEVELOPMENT_APP_ORIGIN_BUILD;
}

export function normalizeAppOrigin(value, allowDevelopmentLoopback = developmentAppOriginsEnabled()) {
  try {
    const url = new URL(value);
    const developmentHttp = allowDevelopmentLoopback && url.protocol === "http:"
      && (url.hostname === "localhost" || url.hostname === "127.0.0.1");
    if (url.username || url.password || (url.protocol !== "https:" && !developmentHttp)) return "";
    return url.origin;
  } catch {
    return "";
  }
}

export function normalizeLoopbackBrokerUrl(value) {
  try {
    const url = new URL(String(value).trim());
    if (url.protocol !== "http:" || url.hostname !== "127.0.0.1") return "";
    if (url.username || url.password || url.search || url.hash || (url.pathname !== "/" && url.pathname !== "")) return "";
    return url.origin;
  } catch {
    return "";
  }
}

export function isValidIntegrationToken(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value)) return false;
  try {
    const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=";
    return atob(padded).length === 32;
  } catch {
    return false;
  }
}

const authEncoder = new TextEncoder();
const authId = /^[A-Za-z0-9_-]{22,43}$/;
const brokerTimeoutMs = 2500;
// The broker answers bootstrap only after asking the OS which executable owns the connection (netstat and
// PowerShell, each capped at 4 s in broker/src/app-identity.ts). Waiting 2.5 s would give up on a busy PC.
const bootstrapTimeoutMs = 10_000;

async function fetchBrokerLimited(url, init, limit, timeoutMs = brokerTimeoutMs) {
  const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...init, signal: controller.signal });
    const declared = response.headers.get("content-length");
    if (declared && (!/^\d+$/.test(declared) || Number(declared) > limit)) throw new Error("BROKER_RESPONSE_TOO_LARGE");
    if (!response.body) return { response, bytes: new Uint8Array() };
    const reader = response.body.getReader(); const chunks = []; let size = 0;
    while (true) {
      const next = await reader.read(); if (next.done) break;
      size += next.value.length;
      if (size > limit) { await reader.cancel(); throw new Error("BROKER_RESPONSE_TOO_LARGE"); }
      chunks.push(next.value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    return { response, bytes };
  } finally { clearTimeout(timer); }
}

function tokenBytes(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/") + "=";
  return Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
}

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function authCanonical(fields) {
  return fields.map((field) => {
    const value = String(field);
    return `${authEncoder.encode(value).length}:${value}`;
  }).join("");
}

async function hmac(token, fields) {
  const key = await crypto.subtle.importKey("raw", tokenBytes(token), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return toBase64Url(new Uint8Array(await crypto.subtle.sign("HMAC", key, authEncoder.encode(authCanonical(fields)))));
}

async function sha256Hex(bytes) {
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map((value) => value.toString(16).padStart(2, "0")).join("");
}

function randomNonce() {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(24)));
}

async function proofMatches(expected, actual) {
  if (typeof actual !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(actual)) return false;
  const left = authEncoder.encode(expected); const right = authEncoder.encode(actual);
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}

export async function authenticatedBrokerFetch(baseUrl, token, path, init = {}) {
  const method = String(init.method ?? "GET").toUpperCase();
  const bodyText = typeof init.body === "string" ? init.body : "";
  const clientNonce = randomNonce();
  const issueExpiresAt = Date.now() + 8000;
  const issueProof = await hmac(token, [1, "issue-challenge", "extension", "extension", clientNonce, issueExpiresAt]);
  const challengeResult = await fetchBrokerLimited(`${baseUrl}/v1/auth/challenge?client=extension&clientNonce=${encodeURIComponent(clientNonce)}`, {
    redirect: "error", cache: "no-store", credentials: "omit",
    headers: { Accept: "application/json", "X-KV-Issue-Expires-At": String(issueExpiresAt), "X-KV-Issue-Proof": issueProof },
  }, 4096);
  const challengeResponse = challengeResult.response; const challengeText = new TextDecoder().decode(challengeResult.bytes);
  if (!challengeResponse.ok) throw new Error(`BROKER_CHALLENGE_HTTP_${challengeResponse.status}`);
  let value;
  try { value = JSON.parse(challengeText); } catch { throw new Error("INVALID_BROKER_CHALLENGE"); }
  if (!value || Object.keys(value).length !== 7 || value.version !== 1 || value.clientKind !== "extension" || !authId.test(value.bootId) || !authId.test(value.challengeNonce) || value.clientNonce !== clientNonce || !Number.isSafeInteger(value.expiresAt) || value.expiresAt <= Date.now() || value.expiresAt > Date.now() + 15000) throw new Error("INVALID_BROKER_CHALLENGE");
  const challengeFields = [1, "server-challenge", "extension", value.bootId, value.challengeNonce, clientNonce, value.expiresAt];
  if (!(await proofMatches(await hmac(token, challengeFields), value.serverProof))) throw new Error("BROKER_IDENTITY_MISMATCH");
  const bodyBytes = authEncoder.encode(bodyText); const bodyHash = await sha256Hex(bodyBytes);
  const requestFields = [1, "request", "extension", value.bootId, value.challengeNonce, clientNonce, value.expiresAt, method, path, bodyHash];
  const responseResult = await fetchBrokerLimited(`${baseUrl}${path}`, {
    ...init, method, body: bodyText || undefined, redirect: "error", cache: "no-store", credentials: "omit",
    headers: { Accept: "application/json", ...(bodyText ? { "Content-Type": "application/json" } : {}),
      "X-KV-Auth-Version": "1", "X-KV-Boot-Id": value.bootId, "X-KV-Challenge": value.challengeNonce,
      "X-KV-Client-Nonce": clientNonce, "X-KV-Expires-At": String(value.expiresAt), "X-KV-Body-SHA256": bodyHash,
      "X-KV-Signature": await hmac(token, requestFields) },
  }, 128 * 1024);
  const response = responseResult.response; const responseBytes = responseResult.bytes; const responseHash = await sha256Hex(responseBytes);
  const responseFields = [1, "response", "extension", value.bootId, value.challengeNonce, clientNonce, value.expiresAt, response.status, responseHash];
  if (!(await proofMatches(await hmac(token, responseFields), response.headers.get("x-kv-response-proof")))) throw new Error("BROKER_RESPONSE_IDENTITY_MISMATCH");
  const responseText = new TextDecoder().decode(responseBytes);
  return { ok: response.ok, status: response.status, json: async () => JSON.parse(responseText) };
}

// Zero-touch pairing: the broker owner (Mail-Thunder) names this extension's origin and the broker
// hands its token out once per boot to a POST carrying exactly that Origin. Only the token value is
// accepted; anything else (wrong status, extra fields, malformed token) yields null and nothing is stored.
export async function fetchBootstrapToken(baseUrl) {
  const result = await fetchBrokerLimited(`${baseUrl}/v1/auth/bootstrap`, {
    method: "POST", body: "{}", redirect: "error", cache: "no-store", credentials: "omit",
    headers: { Accept: "application/json", "Content-Type": "application/json" },
  }, 4096, bootstrapTimeoutMs);
  if (result.response.status !== 200) return null;
  let value;
  try { value = JSON.parse(new TextDecoder().decode(result.bytes)); } catch { return null; }
  if (!value || typeof value !== "object" || Object.keys(value).length !== 2 || value.version !== 1 || !isValidIntegrationToken(value.token)) return null;
  return value.token;
}

// Firefox gives this add-on a random moz-extension UUID per install, so the broker's Origin-pinned HTTP
// bootstrap cannot recognise it. The verified browser native host returns the versioned scoped credential.
export const NATIVE_BOOTSTRAP_REQUEST = Object.freeze({ type: "broker.token" });
export const NATIVE_INTEGRATION_TOKEN_VERSION = 3;

export function tokenFromNativeAnswer(answer) {
  if (!answer || typeof answer !== "object" || Array.isArray(answer)) return null;
  if (Object.keys(answer).length !== 2 || answer.version !== NATIVE_INTEGRATION_TOKEN_VERSION || !isValidIntegrationToken(answer.token)) return null;
  return answer.token;
}

/** The address to store from the settings page: "" when left empty (it is optional), null when it is not usable. */
export function appOriginToSave(value) {
  const text = String(value ?? "").trim();
  return text === "" ? "" : normalizeAppOrigin(text) || null;
}

/**
 * What saving the settings page does to the connection switch. `aiBrokerTurnedOff` remembers that a person
 * switched it off, which a cleared token alone cannot say: a fresh install looks exactly the same.
 */
export function brokerSwitchAfterSave(previous, enabled) {
  return { aiBrokerEnabled: enabled, aiBrokerTurnedOff: !enabled && (previous?.aiBrokerEnabled === true || previous?.aiBrokerTurnedOff === true) };
}

/** Stores a token the native host handed out. A new install is switched on; a switch a person turned off stays off. */
export function settingsWithBootstrapToken(latest, token, brokerUrl) {
  return {
    ...latest,
    aiBrokerEnabled: latest.aiBrokerEnabled || (latest.aiBrokerTurnedOff !== true && !isValidIntegrationToken(latest.integrationToken)),
    brokerUrl, integrationToken: token, integrationTokenVersion: NATIVE_INTEGRATION_TOKEN_VERSION,
  };
}

export function isFirefoxExtensionUrl(url) {
  return typeof url === "string" && url.startsWith("moz-extension://");
}

export function usernameHint(username) {
  if (typeof username !== "string" || username.length < 3) return "••••";
  return `${username.slice(0, 1)}•••${username.slice(-1)}`;
}

function ipv4Parts(hostname) {
  const parts = hostname.split(".");
  if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part))) return null;
  const values = parts.map(Number);
  return values.every((value) => value >= 0 && value <= 255) ? values : null;
}

export function classifyAutofillUrl(value) {
  try {
    const url = new URL(String(value));
    if (url.username || url.password) return { allowed: false, reason: "CREDENTIALS_IN_URL" };
    if (url.protocol === "https:") return { allowed: true, transport: "https", origin: url.origin, risk: "none" };
    if (url.protocol !== "http:") return { allowed: false, reason: "SCHEME" };
    const hostname = url.hostname.toLowerCase();
    const ipv4 = ipv4Parts(hostname);
    const isRfc1918 = Boolean(ipv4 && (ipv4[0] === 10 || (ipv4[0] === 172 && ipv4[1] >= 16 && ipv4[1] <= 31) || (ipv4[0] === 192 && ipv4[1] === 168)));
    const isLoopback = hostname === "localhost" || hostname === "[::1]" || Boolean(ipv4 && ipv4[0] === 127);
    const isLocalName = hostname.endsWith(".local") && hostname.length > ".local".length;
    const isSingleLabel = !hostname.includes(".") && !hostname.includes(":") && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(hostname);
    if (!isRfc1918 && !isLoopback && !isLocalName && !isSingleLabel) return { allowed: false, reason: "PUBLIC_HTTP" };
    return { allowed: true, transport: "lan-http", origin: url.origin, risk: isSingleLabel && !isLoopback ? "single-label-dns" : "plaintext-lan" };
  } catch {
    return { allowed: false, reason: "INVALID_URL" };
  }
}

const CREDENTIAL_KEYS = new Set(["id", "title", "space", "path", "username", "password", "urls", "autoTypeRules", "totp", "idpOrigins", "searchMetadata", "searchHints", "extraFields", "signInWith", "browserFill", "equivalentHosts"]);
const SIGN_IN_PROVIDERS = new Set(["google", "apple", "microsoft", "github", "facebook", "line", "x", "yahoo-japan", "other"]);

function validateSignInWith(value) {
  if (value === undefined) return undefined;
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).some((key) => key !== "provider" && key !== "accountLabel")) return null;
  if (!SIGN_IN_PROVIDERS.has(value.provider)) return null;
  if (value.accountLabel !== undefined && (typeof value.accountLabel !== "string" || value.accountLabel.trim() === "" || value.accountLabel.length > 200)) return null;
  return { provider: value.provider, ...(value.accountLabel === undefined ? {} : { accountLabel: value.accountLabel }) };
}

// Additional vault fields the person marked to be typed into the site (PIN, confirmation number, ...).
// Label and value only.
function validateExtraFields(value) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 20) return null;
  const fields = [];
  for (const field of value) {
    if (!field || typeof field !== "object" || Array.isArray(field) || Object.keys(field).some((key) => key !== "label" && key !== "value")) return null;
    if (typeof field.label !== "string" || field.label.trim() === "" || field.label.length > 100 || typeof field.value !== "string" || field.value === "" || field.value.length > 2000) return null;
    fields.push({ label: field.label, value: field.value });
  }
  return fields;
}

function validateBrowserFill(value) {
  if (value === undefined) return undefined;
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).some((key) => key !== "mode")) return null;
  if (!["normal", "never", "exactHost"].includes(value.mode)) return null;
  return { mode: value.mode };
}

export function validateCredential(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).some((key) => !CREDENTIAL_KEYS.has(key))) return null;
  const { id, title, space, path, username, password, urls, autoTypeRules, totp, idpOrigins } = value;
  if (
    typeof id !== "string" || id.length < 1 || id.length > 100 ||
    typeof title !== "string" || title.length > 200 ||
    !["shared", "personal"].includes(space) ||
    typeof path !== "string" || path.length > 1000 ||
    typeof username !== "string" || username.length > 2000 ||
    typeof password !== "string" || password.length > 10000 ||
    !Array.isArray(urls) || urls.length > 20
  ) return null;
  const safeUrls = urls.filter((url) => typeof url === "string" && url.length <= 2048);
  // A URL-less login (an app password, a Wi-Fi key) is sent for app unlock. It has no origin, so page fill never
  // offers it; refusing it here used to reject the whole session for any vault holding one.
  if (urls.length > 0 && safeUrls.length === 0) return null;
  let safeAutoTypeRules; let safeIdpOrigins;
  try { safeAutoTypeRules = validateAutoTypeRules(autoTypeRules ?? []); safeIdpOrigins = validateIdpOrigins(idpOrigins); }
  catch { return null; }
  const extraFields = validateExtraFields(value.extraFields);
  if (extraFields === null) return null;
  const signInWith = validateSignInWith(value.signInWith);
  if (signInWith === null) return null;
  const equivalentHosts = validateEquivalentHosts(value.equivalentHosts);
  if (equivalentHosts === null) return null;
  const browserFill = validateBrowserFill(value.browserFill);
  if (browserFill === null || browserFill?.mode === "never") return null;
  if (totp !== undefined && (typeof totp !== "string" || totp.length > 2048 || (totp !== "" && !isValidOtpAuthUri(totp)))) return null;
  const searchMetadata = value.searchMetadata ?? {
    title, aliases: [], purpose: "", hosts: sanitizeCredentialMetadata({ id, urls: safeUrls }).origins.map(origin => new URL(origin).hostname),
  };
  if (typeof searchMetadata.title !== "string" || typeof searchMetadata.purpose !== "string" ||
    !Array.isArray(searchMetadata.aliases) || !searchMetadata.aliases.every(term => typeof term === "string") ||
    !Array.isArray(searchMetadata.hosts) || !searchMetadata.hosts.every(term => typeof term === "string")) return null;
  // Older PWAs include app-specific searchHints. They are never browser search metadata.
  return { id, title, space, path, username, password, urls: safeUrls, autoTypeRules: safeAutoTypeRules, totp: totp ?? "", idpOrigins: safeIdpOrigins, extraFields, equivalentHosts,
    ...(signInWith ? { signInWith } : {}), ...(browserFill ? { browserFill } : {}),
    searchMetadata: { title: searchMetadata.title, aliases: searchMetadata.aliases, purpose: searchMetadata.purpose, hosts: searchMetadata.hosts } };
}

const FILL_ITEM_KEYS = new Set(["id", "title", "space", "path", "kind", "fields"]);
const FILL_FIELD_KEYS = new Set(["purpose", "label", "value"]);
// A card or address item as the extension keeps it, or null when anything in it is refused. The vault runs the same
// check before sending, because one refused item rejects the complete session.
export function validateFillItem(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).some((key) => !FILL_ITEM_KEYS.has(key))) return null;
  const { id, title, space, path, kind, fields } = value;
  if (typeof id !== "string" || id.length < 1 || id.length > 100 || typeof title !== "string" || title.length > 200 ||
    !["shared", "personal"].includes(space) || typeof path !== "string" || path.length > 1000 ||
    !["card", "identity"].includes(kind) || !Array.isArray(fields) || fields.length < 1 || fields.length > 30) return null;
  const safeFields = [];
  for (const field of fields) {
    if (!field || typeof field !== "object" || Array.isArray(field) || Object.keys(field).some((key) => !FILL_FIELD_KEYS.has(key)) ||
      typeof field.purpose !== "string" || field.purpose.length < 1 || field.purpose.length > 64 ||
      typeof field.label !== "string" || field.label.length > 100 || typeof field.value !== "string" || field.value.length < 1 || field.value.length > 2000) return null;
    safeFields.push({ purpose: field.purpose, label: field.label, value: field.value });
  }
  return { id, title, space, path, kind, fields: safeFields };
}

export function sanitizeCredentialMetadata(credential) {
  const origins = [...new Set(credential.urls.flatMap((value) => {
    try {
      const policy = classifyAutofillUrl(value);
      return policy.allowed ? [policy.origin] : [];
    } catch {
      return [];
    }
  }))];
  return {
    id: credential.id,
    origins,
  };
}

export function metadataForActiveOrigin(credentials, activeOrigin) {
  const activePolicy = classifyAutofillUrl(activeOrigin);
  if (!activePolicy.allowed || activePolicy.origin !== activeOrigin) return [];
  const host = new URL(activeOrigin).hostname;
  const entries = credentials
    .filter((credential) => !credential.signInWith)
    .filter((credential) => sanitizeCredentialMetadata(credential).origins.includes(activeOrigin))
    .slice(0, 10)
    .map(({ id, searchMetadata }) => {
      const entry = { id, origins: [activeOrigin] };
      if (!searchMetadata) return entry;
      const { title, aliases, purpose, hosts } = searchMetadata;
      return { ...entry, searchMetadata: { title, aliases, purpose, hosts: hosts.includes(host) ? [host] : [] } };
    });
  // Leave room for the active tab binding inside the broker's 64 KiB request limit.
  if (new TextEncoder().encode(JSON.stringify(entries)).length > 60 * 1024) {
    return entries.map(({ id, origins }) => ({ id, origins }));
  }
  return entries;
}

export function exactAllowedPageMatch(pageValue, expectedValue) {
  try {
    const page = new URL(pageValue);
    const expected = new URL(expectedValue);
    const pagePolicy = classifyAutofillUrl(pageValue);
    const expectedPolicy = classifyAutofillUrl(expectedValue);
    return pagePolicy.allowed && expectedPolicy.allowed && page.protocol === expected.protocol && page.hostname === expected.hostname && page.port === expected.port;
  } catch {
    return false;
  }
}

/** When to ask the desktop's native host again after another failed try: 1, 2, 4, 8, then every 10 minutes. */
export function nextBootstrapTry(previous, now) {
  const failures = (previous?.failures ?? 0) + 1;
  return { failures, notBefore: now + Math.min(60_000 * 2 ** (failures - 1), 600_000) };
}

/** A page may ask for passkeys of its own host or of a parent domain, never of a sibling or a bare suffix like "com". */
export function passkeyRpIdMatches(origin, rpId) {
  if (typeof rpId !== "string" || rpId === "") return false;
  const host = hostOf(origin);
  return host === rpId || (rpId.includes(".") && host.endsWith(`.${rpId}`));
}

// Local-app handoff (Key Vault -> registered loopback app such as Mail-Thunder).
export function isLoopbackDeliverUrl(value) {
  try {
    const url = new URL(String(value));
    return url.protocol === "http:" && url.hostname === "127.0.0.1" && url.port !== "" && !url.username && !url.password && !url.search && !url.hash;
  } catch {
    return false;
  }
}

function normalizedDiscoveryValue(value) {
  return typeof value === "string" ? value.normalize("NFKC").trim().toLowerCase() : "";
}

export function handoffCandidates(credentials, match, context = {}) {
  const email = String(match?.email ?? "").trim().toLowerCase();
  const hosts = (Array.isArray(match?.hosts) ? match.hosts : []).map((host) => String(host).trim().toLowerCase()).filter((host) => host.includes("."));
  const appUnlockDiscovery = context?.appUnlock === true;
  const profileHint = appUnlockDiscovery ? normalizedDiscoveryValue(match?.profileHint) : "";
  const appName = appUnlockDiscovery ? normalizedDiscoveryValue(context?.appName) : "";
  const hostMatches = (hostname) => hosts.includes(hostname);
  const candidates = credentials
    .filter((credential) => !credential.signInWith)
    .map((credential) => {
      const origins = credential.urls.flatMap((value) => {
        const policy = classifyAutofillUrl(value);
        if (!policy.allowed) return [];
        try { return hostMatches(new URL(value).hostname.toLowerCase()) ? [policy.origin] : []; } catch { return []; }
      });
      const hints = new Set((Array.isArray(credential.searchHints) ? credential.searchHints : [])
        .map(normalizedDiscoveryValue).filter(Boolean));
      const emailMatch = email !== "" && (normalizedDiscoveryValue(credential.username) === email || hints.has(normalizedDiscoveryValue(email)));
      const profileMatch = profileHint !== "" && hints.has(profileHint);
      const appMatch = appName !== "" && hints.has(appName);
      if (origins.length === 0 && !emailMatch && !profileMatch && !appMatch) return null;
      const reasons = [origins.length ? "host" : "", emailMatch ? "email" : "", profileMatch ? "profile" : "", appMatch ? "app" : ""].filter(Boolean);
      const score = (profileMatch ? 32 : 0) + (appMatch ? 16 : 0) + (origins.length ? 8 : 0) + (emailMatch ? 4 : 0);
      return { credential, siteOrigin: origins[0] ?? null, matchReason: reasons.join("+"), score };
    })
    .filter(Boolean);
  const preferred = profileHint !== "" && candidates.some((candidate) => candidate.matchReason.includes("profile"))
    ? candidates.filter((candidate) => candidate.matchReason.includes("profile"))
    : appName !== "" && candidates.some((candidate) => candidate.matchReason.includes("app"))
      ? candidates.filter((candidate) => candidate.matchReason.includes("app"))
      : candidates;
  return preferred.sort((a, b) => b.score - a.score || a.credential.path.localeCompare(b.credential.path));
}

// ---- Turning silence into a warning (phishing) ----
// The real defence is that items are offered only on registered origins, so a fake site gets nothing. But a silent
// empty list makes people think the vault is out of order and type the password by hand. So when there is no
// candidate and the vault has an item whose host looks similar, that item is named. The aim is to make people
// notice, not to detect homographs exactly; when unsure, warn. A warning never leads to filling.

/** Collapses look-alike characters into one skeleton. Only replacements seen in practice: rn/m, 0/o, 1/l/i, ... */
function hostSkeleton(hostname) {
  return hostname.toLowerCase()
    .replace(/rn/gu, "m").replace(/vv/gu, "w").replace(/cl/gu, "d")
    .replace(/[0]/gu, "o").replace(/[1l]/gu, "i").replace(/[5]/gu, "s").replace(/[$]/gu, "s")
    .replace(/[^a-z0-9]/gu, "");
}

/** Edit distance. Host names are short, so the plain table is enough. */
function editDistance(left, right) {
  if (Math.abs(left.length - right.length) > 4) return 99;
  let previous = Array.from({ length: right.length + 1 }, (_, index) => index);
  for (let i = 1; i <= left.length; i += 1) {
    const current = [i];
    for (let j = 1; j <= right.length; j += 1) {
      current[j] = Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (left[i - 1] === right[j - 1] ? 0 : 1));
    }
    previous = current;
  }
  return previous[right.length];
}

function hostOf(value) {
  try { return new URL(String(value)).hostname.toLowerCase(); } catch { return ""; }
}

/**
 * How the page's host resembles a host registered in the vault.
 * A match (the same host or a subdomain) is the real site and is offered as a normal candidate instead.
 */
export function lookalikeReason(pageHost, vaultHost) {
  if (!pageHost || !vaultHost || pageHost === vaultHost) return null;
  if (pageHost.endsWith(`.${vaultHost}`)) return null;
  // A registered host swallowed as labels, as in `example.com.login-secure.test`.
  if (pageHost.includes(`${vaultHost}.`) || pageHost.includes(`.${vaultHost}-`) || pageHost.startsWith(`${vaultHost}-`)) return "embedded";
  if (vaultHost.length >= 5 && hostSkeleton(pageHost) === hostSkeleton(vaultHost)) return "confusable";
  // How punycode looks on screen is unknown here, so only the ASCII part of each label is compared, without decoding,
  // and a close one is always reported.
  if (pageHost.includes("xn--")) {
    const stem = pageHost.split(".").map((label) => label.startsWith("xn--") ? label.slice(4).replace(/-[a-z0-9]+$/u, "") : label).join(".");
    if (stem !== pageHost && (hostSkeleton(stem) === hostSkeleton(vaultHost) || editDistance(stem, vaultHost) <= 2)) return "punycode";
  }
  const distance = editDistance(pageHost, vaultHost);
  if (vaultHost.length >= 6 && distance > 0 && distance <= 2) return "similar";
  return null;
}

/**
 * When nothing can be offered on this page, the items whose host it resembles.
 * Holds neither secret values nor unmasked IDs; the caller shows only the path and the host.
 */
export function lookalikeVaultEntries(credentials, pageUrl) {
  const pageHost = hostOf(pageUrl);
  if (!pageHost) return [];
  const found = [];
  for (const credential of credentials) {
    for (const url of credential.urls) {
      const vaultHost = hostOf(url);
      const reason = lookalikeReason(pageHost, vaultHost);
      if (!reason) continue;
      found.push({ id: credential.id, title: credential.title, path: credential.path, expectedHost: vaultHost, reason });
      break;
    }
  }
  return found.slice(0, 5);
}

export async function protectHandoffDelivery(deliverKeyB64, { appId, requestId, handoffId }, timestamp, plaintext) {
  const protocol = "key-vault/app-delivery/v2";
  const master = await crypto.subtle.importKey("raw", tokenBytes(deliverKeyB64), "HKDF", false, ["deriveKey"]);
  const params = { name: "HKDF", hash: "SHA-256", salt: authEncoder.encode(protocol) };
  const encryptionKey = await crypto.subtle.deriveKey(
    { ...params, info: authEncoder.encode("body") }, master, { name: "AES-GCM", length: 256 }, false, ["encrypt"],
  );
  const receiptKey = await crypto.subtle.deriveKey(
    { ...params, info: authEncoder.encode("receipt") }, master, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["verify"],
  );
  const deliveryId = crypto.randomUUID();
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const additionalData = authEncoder.encode(JSON.stringify([protocol, 2, appId, requestId, handoffId, deliveryId, timestamp]));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData }, encryptionKey, authEncoder.encode(plaintext));
  const nonceText = toBase64Url(nonce);
  const ciphertext = toBase64Url(new Uint8Array(encrypted));
  const envelope = { version: 2, deliveryId, timestamp, nonce: nonceText, ciphertext };
  return {
    body: JSON.stringify(envelope),
    async verifyReceipt(receipt) {
      if (receipt?.version !== 2 || receipt.deliveryId !== deliveryId || receipt.timestamp !== timestamp
        || !isValidIntegrationToken(receipt.proof)) return false;
      const proof = tokenBytes(receipt.proof);
      if (toBase64Url(proof) !== receipt.proof) return false;
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", authEncoder.encode(JSON.stringify([nonceText, ciphertext]))));
      const material = new Uint8Array(additionalData.length + digest.length);
      material.set(additionalData);
      material.set(digest, additionalData.length);
      return crypto.subtle.verify("HMAC", receiptKey, proof, material);
    },
  };
}
