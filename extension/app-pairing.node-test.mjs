/**
 * Local app pairing, the extension side (behind the approval UI).
 *
 * No mocks: a real broker daemon child process, real loopback TCP, real HTTP, real challenge
 * authentication, a real file (the broker's ledger JSON) and the SHA-256 of a real executable (this node).
 * Only `chrome.storage.session`, an API that does not exist outside a service worker, is given as an
 * implementation of the same contract (the same approach as app-grant.node-test.mjs).
 *
 * What is checked:
 *   - No approval while locked. The broker is only told "locked", and the app receives LOCKED.
 *   - When a person approves once while unlocked, a token for that app is passed to it **exactly once**.
 *   - register succeeds with that token (the app becomes a registered app).
 *   - A refusal comes back as DENIED.
 *   - After revocation, not even a challenge can be obtained with that token.
 */
import { mkdtempSync, rmSync } from "node:fs";
import assert from "node:assert/strict";
import test from "node:test";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer as createTcpServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { PAIRING_PENDING_KEY, createAppPairing, validatePendingPairing } from "./background/app-pairing.js";
import { authenticatedBrokerFetch } from "./security.js";

// The spawned daemon must not read or write the real broker state under ~/.key-vault-broker: that is the
// user's own pairing ledger and signing queue (thousands of records, slow to load at start-up).
const isolatedBrokerState = mkdtempSync(join(tmpdir(), "kv-pairing-ext-state-"));
process.once("exit", () => rmSync(isolatedBrokerState, { recursive: true, force: true }));
const isolatedBrokerEnv = {
  KV_BROKER_PAIRING_PATH: join(isolatedBrokerState, "paired-apps.json"),
  KV_BROKER_SIGNING_STATE_PATH: join(isolatedBrokerState, "signing-queue"),
};

const brokerDist = join(import.meta.dirname, "..", "broker", "dist");
const APP_ID = "fax-desktop";
const NODE_SHA256 = createHash("sha256").update(await readFile(process.execPath)).digest("hex");

function memoryArea() {
  const data = new Map();
  return {
    async get(keys) {
      const list = keys === undefined ? [...data.keys()] : Array.isArray(keys) ? keys : [keys];
      return Object.fromEntries(list.filter((key) => data.has(key)).map((key) => [key, data.get(key)]));
    },
    async set(values) { for (const [key, value] of Object.entries(values)) data.set(key, value); },
    async remove(keys) { for (const key of Array.isArray(keys) ? keys : [keys]) data.delete(key); },
  };
}

async function freePort() {
  const server = createTcpServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

async function healthy(port) {
  try { return (await fetch(`http://127.0.0.1:${port}/v1/health`)).ok; } catch { return false; }
}

async function waitFor(condition, message, timeoutMs = 15_000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (await condition()) return true;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(message);
}

/**
 * Starts a real daemon on a free port; returns the extension's `createAppPairing` and plain app-side HTTP.
 */
async function realBroker(t, { unlocked }) {
  const port = await freePort();
  const tokenText = randomBytes(32).toString("base64url");
  const workspace = await mkdtemp(join(tmpdir(), "kv-pairing-ext-"));
  const statePath = join(workspace, "paired-apps.json");
  const daemon = spawn(process.execPath, [join(brokerDist, "daemon.js")], {
    env: { ...process.env, ...isolatedBrokerEnv, KV_BROKER_TOKEN: tokenText, KV_BROKER_PORT: String(port), KV_BROKER_PAIRING_PATH: statePath },
    stdio: ["ignore", "ignore", "pipe"], windowsHide: true,
  });
  let stderr = "";
  daemon.stderr.on("data", (chunk) => { stderr += String(chunk).slice(-2000); });
  t.after(async () => { daemon.kill(); await rm(workspace, { recursive: true, force: true }).catch(() => undefined); });
  await waitFor(() => healthy(port), `broker daemon did not start: ${stderr}`);

  const baseUrl = `http://127.0.0.1:${port}`;
  const storage = memoryArea();
  const session = { credentials: [], expiresAt: Date.now() + 5 * 60_000 };
  const live = { unlocked };
  const pairing = createAppPairing({
    brokerFetch: async (path, init = {}) => {
      const response = await authenticatedBrokerFetch(baseUrl, tokenText, path, init);
      if (!response.ok) throw new Error(`BROKER_HTTP_${response.status}`);
      return response;
    },
    getLiveSession: async () => (live.unlocked ? session : null),
    getSettings: async () => ({ aiBrokerEnabled: true }),
    storage,
  });

  /** A call from the app side (without a token). */
  const asUnpairedApp = async (method, path, body) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const response = await fetch(`${baseUrl}${path}`, {
      method,
      ...(payload === undefined ? {} : { headers: { "Content-Type": "application/json" }, body: payload }),
    });
    const text = await response.text();
    return { status: response.status, body: text ? JSON.parse(text) : {} };
  };

  const { decodeBrokerToken } = await import(pathToFileURL(join(brokerDist, "config.js")));
  const { authenticatedBrokerCall } = await import(pathToFileURL(join(brokerDist, "challenge-client.js")));
  /** A call as a paired app (its own token + X-KV-App-Id). */
  const asPairedApp = async (appToken, path, method = "GET", body) => {
    const reply = await authenticatedBrokerCall(
      { port, token: decodeBrokerToken(appToken) }, path, method,
      body === undefined ? "" : JSON.stringify(body), undefined, APP_ID,
    );
    return { status: reply.status, body: reply.bodyText ? JSON.parse(reply.bodyText) : undefined };
  };

  return { port, tokenText, statePath, pairing, storage, live, asUnpairedApp, asPairedApp };
}

function registerBody() {
  return {
    appId: APP_ID, displayName: "FAX-Desktop",
    deliverUrl: "http://127.0.0.1:5997/v1/keyvault/deliver",
    deliverKeyB64: randomBytes(32).toString("base64url"),
    expiresAt: Date.now() + 60 * 60 * 1000,
  };
}

test("施錠中は承認できず、アプリには LOCKED が返る (解錠を促せる)", async (t) => {
  const kit = await realBroker(t, { unlocked: false });
  const requested = await kit.asUnpairedApp("POST", "/v1/apps/pair-request", { appId: APP_ID, displayName: "FAX-Desktop" });
  assert.equal(requested.status, 202, JSON.stringify(requested.body));
  const pairingId = requested.body.pairingId;

  const pending = await kit.pairing.pollPairings();
  assert.equal(pending.length, 1, "施錠中でも保留は消さない (解錠すれば承認できる)");
  const context = await kit.pairing.pairingContext();
  assert.equal(context.locked, true);
  assert.equal(context.pairings[0].displayName, "FAX-Desktop");
  assert.equal(context.pairings[0].code, null, "an app that did not offer to show a number has none");

  // The app can show "please unlock" instead of "please approve".
  const seen = await kit.asUnpairedApp("GET", `/v1/apps/pair-request/${pairingId}`);
  assert.equal(seen.body.state, "LOCKED");

  // Trying to approve while locked creates no grant.
  assert.deepEqual(await kit.pairing.approvePairing(pairingId), { ok: false, error: "LOCKED" });
  assert.equal((await kit.asUnpairedApp("GET", `/v1/apps/pair-request/${pairingId}`)).body.state, "LOCKED");
});

test("解錠中に人が 1 回承認すると、そのアプリ専用の token が 1 回だけ渡り、register が通る", async (t) => {
  const kit = await realBroker(t, { unlocked: true });
  const requested = await kit.asUnpairedApp("POST", "/v1/apps/pair-request", { appId: APP_ID, displayName: "FAX-Desktop" });
  assert.equal(requested.status, 202, JSON.stringify(requested.body));
  assert.equal(requested.body.token, undefined, "pair-request の応答に token は載らない");
  const pairingId = requested.body.pairingId;

  await kit.pairing.pollPairings();
  const context = await kit.pairing.pairingContext();
  assert.equal(context.locked, false);
  assert.equal(context.pairings.length, 1);
  // The person sees the executable the broker observed from the connection, not what the app claims.
  assert.equal(context.pairings[0].binaryPath.toLowerCase(), process.execPath.toLowerCase());
  assert.equal(context.pairings[0].shortHash, NODE_SHA256.slice(0, 8));

  const approved = await kit.pairing.approvePairing(pairingId);
  assert.equal(approved.ok, true, JSON.stringify(approved));
  assert.equal(approved.persisted, true, "台帳はディスクに残る (broker 再起動後も再承認は要らない)");
  assert.deepEqual((await kit.storage.get(PAIRING_PENDING_KEY))[PAIRING_PENDING_KEY], [], "承認した保留は消える");

  const claimed = await kit.asUnpairedApp("GET", `/v1/apps/pair-request/${pairingId}`);
  assert.equal(claimed.body.state, "APPROVED");
  assert.match(claimed.body.token, /^[A-Za-z0-9_-]{43}$/u);
  assert.notEqual(claimed.body.token, kit.tokenText, "broker token の使い回しではない");

  assert.equal((await kit.asUnpairedApp("GET", `/v1/apps/pair-request/${pairingId}`)).status, 409, "token は 1 回だけ");

  const registered = await kit.asPairedApp(claimed.body.token, "/v1/apps/register", "POST", registerBody());
  assert.equal(registered.status, 200, JSON.stringify(registered.body));
  assert.equal(registered.body.appId, APP_ID);

  // No secrets are left in the ledger.
  const ledger = await readFile(kit.statePath, "utf8");
  assert.doesNotMatch(ledger, new RegExp(kit.tokenText.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")));
  assert.doesNotMatch(ledger, new RegExp(claimed.body.token.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")));

  // After revocation, not even a challenge can be obtained with that token.
  const listed = await kit.pairing.listPairedApps();
  assert.equal(listed.ok, true);
  assert.equal(listed.apps.length, 1);
  assert.equal(listed.apps[0].appId, APP_ID);
  assert.equal(listed.apps[0].revokedAt, null);
  assert.equal(listed.apps[0].shortHash, NODE_SHA256.slice(0, 8));

  assert.deepEqual(await kit.pairing.revokePairedApp(APP_ID), { ok: true, appId: APP_ID });
  await assert.rejects(() => kit.asPairedApp(claimed.body.token, "/v1/apps/register", "POST", registerBody()), /BROKER_CHALLENGE_HTTP_401/u);
  const afterRevoke = await kit.pairing.listPairedApps();
  assert.equal(typeof afterRevoke.apps[0].revokedAt, "number", "取り消しは墓標として残る");
});

test("拒否すると DENIED が返り、token は発行されない", async (t) => {
  const kit = await realBroker(t, { unlocked: true });
  const requested = await kit.asUnpairedApp("POST", "/v1/apps/pair-request", { appId: APP_ID, displayName: "FAX-Desktop" });
  const pairingId = requested.body.pairingId;
  await kit.pairing.pollPairings();
  assert.deepEqual(await kit.pairing.denyPairing(pairingId), { ok: true });
  const seen = await kit.asUnpairedApp("GET", `/v1/apps/pair-request/${pairingId}`);
  assert.equal(seen.body.state, "DENIED");
  assert.equal(seen.body.token, undefined);
  assert.deepEqual((await kit.pairing.listPairedApps()).apps, [], "拒否は台帳に何も残さない");
});

test("実行ファイルのパスとハッシュが無い保留は人へ出さない (§25.10.8 と同じ安全側)", () => {
  const base = {
    pairingId: "A".repeat(43), appId: APP_ID, displayName: "FAX-Desktop",
    binaryPath: process.execPath, binarySha256: NODE_SHA256,
    createdAt: Date.now(), expiresAt: Date.now() + 60_000,
  };
  assert.ok(validatePendingPairing(base));
  assert.equal(validatePendingPairing({ ...base, binarySha256: undefined }), null);
  assert.equal(validatePendingPairing({ ...base, binaryPath: "" }), null);
  assert.equal(validatePendingPairing({ ...base, expiresAt: Date.now() - 1 }), null, "期限切れは出さない");
  assert.equal(validatePendingPairing({ ...base, appId: "FAX Desktop" }), null);
});
