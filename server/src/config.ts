import { isIP } from "node:net";
import { resolve } from "node:path";

export interface OwnerSigningKey {
  signingKeyId: string;
  publicKey: string;
  generation: 1;
}

export function parseOwnerSigningKey(value: unknown): OwnerSigningKey {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("Invalid initial Owner signing key");
  const { signingKeyId, publicKey, generation } = value as Record<string, unknown>;
  if (Object.keys(value).length !== 3 || typeof signingKeyId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(signingKeyId) ||
      typeof publicKey !== "string" || !canonicalSecret(publicKey) || generation !== 1) {
    throw new Error("Invalid initial Owner signing key");
  }
  return { signingKeyId, publicKey, generation };
}

export interface ServerConfig {
  port: number;
  host: string;
  databasePath: string;
  allowedOrigins: string[];
  revisionRetention: number;
  maxEnvelopeBytes: number;
  /** true: every proxy (the leftmost forwarded address wins); a number: that many proxies; a list: these addresses. */
  trustProxy: boolean | number | string[];
  bootstrap?: {
    organizationId: string;
    organizationName: string;
    ownerUserId: string;
    ownerEmail: string;
    ownerDisplayName: string;
    ownerDeviceId: string;
    ownerDeviceName: string;
    ownerDeviceToken: string;
    encryptedManagementKey: unknown;
    ownerSigningKey?: OwnerSigningKey;
  };
}

function positiveInteger(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new Error("Expected a positive integer environment value");
  }
  return parsed;
}

function canonicalSecret(value: string): boolean {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return false;
  const decoded = Buffer.from(value, "base64url");
  return decoded.length === 32 && decoded.toString("base64url") === value;
}

function allowedOrigins(value: string | undefined): string[] {
  const origins = (value ?? "http://localhost:5173")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);
  if (origins.length === 0 || origins.includes("*")) {
    throw new Error("KV_ALLOWED_ORIGINS must contain exact origins and cannot use a wildcard");
  }
  for (const origin of origins) {
    let parsed: URL;
    try {
      parsed = new URL(origin);
    } catch {
      throw new Error("KV_ALLOWED_ORIGINS contains an invalid origin");
    }
    const loopback = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "[::1]";
    if (parsed.origin !== origin || (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && loopback))) {
      throw new Error("KV_ALLOWED_ORIGINS must use exact HTTPS origins (HTTP is loopback-only)");
    }
  }
  return [...new Set(origins)];
}

function trustedProxies(value: string | undefined): ServerConfig["trustProxy"] {
  const text = value?.trim() ?? "";
  if (text === "" || text === "false") return false;
  if (text === "true") return true;
  if (/^[1-9]\d?$/.test(text)) return Number(text);
  const addresses = text.split(",").map((address) => address.trim());
  const valid = addresses.every((address) => {
    const [host = "", prefix, ...rest] = address.split("/");
    const version = isIP(host);
    return version !== 0 && rest.length === 0 &&
      (prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= (version === 4 ? 32 : 128)));
  });
  if (!valid) {
    throw new Error("KV_TRUST_PROXY must be true, false, the number of proxies, or a comma-separated list of proxy addresses");
  }
  return addresses;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const dataDir = resolve(env.KV_DATA_DIR ?? "./data");
  const ownerToken = env.KV_BOOTSTRAP_OWNER_TOKEN;
  const encryptedManagementKey = env.KV_BOOTSTRAP_MANAGEMENT_KEY_JSON;
  const ownerSigningKey = env.KV_BOOTSTRAP_OWNER_SIGNING_KEY_JSON;
  let bootstrap: ServerConfig["bootstrap"];

  if (ownerToken || encryptedManagementKey || ownerSigningKey !== undefined) {
    if (!ownerToken || !encryptedManagementKey || !canonicalSecret(ownerToken)) {
      throw new Error("Bootstrap requires a canonical 256-bit Base64URL token and KV_BOOTSTRAP_MANAGEMENT_KEY_JSON");
    }
    let parsedKey: unknown;
    try {
      parsedKey = JSON.parse(encryptedManagementKey);
    } catch {
      throw new Error("KV_BOOTSTRAP_MANAGEMENT_KEY_JSON must be valid JSON");
    }
    bootstrap = {
      organizationId: env.KV_BOOTSTRAP_ORGANIZATION_ID ?? "00000000-0000-4000-8000-000000000001",
      organizationName: env.KV_BOOTSTRAP_ORGANIZATION_NAME ?? "Key Vault",
      ownerUserId: env.KV_BOOTSTRAP_OWNER_USER_ID ?? "00000000-0000-4000-8000-000000000002",
      ownerEmail: env.KV_BOOTSTRAP_OWNER_EMAIL ?? "owner@localhost",
      ownerDisplayName: env.KV_BOOTSTRAP_OWNER_NAME ?? "Owner",
      ownerDeviceId: env.KV_BOOTSTRAP_OWNER_DEVICE_ID ?? "00000000-0000-4000-8000-000000000003",
      ownerDeviceName: env.KV_BOOTSTRAP_OWNER_DEVICE_NAME ?? "Bootstrap device",
      ownerDeviceToken: ownerToken,
      encryptedManagementKey: parsedKey,
      ...(ownerSigningKey !== undefined ? { ownerSigningKey: parseOwnerSigningKey(JSON.parse(ownerSigningKey)) } : {}),
    };
  }

  return {
    port: positiveInteger(env.KV_PORT, 8787),
    host: env.KV_HOST ?? "0.0.0.0",
    databasePath: env.KV_DATABASE_PATH ?? resolve(dataDir, "key-vault.sqlite"),
    allowedOrigins: allowedOrigins(env.KV_ALLOWED_ORIGINS),
    revisionRetention: positiveInteger(env.KV_REVISION_RETENTION, 50),
    maxEnvelopeBytes: positiveInteger(env.KV_MAX_ENVELOPE_BYTES, 10 * 1024 * 1024),
    trustProxy: trustedProxies(env.KV_TRUST_PROXY),
    bootstrap,
  };
}
