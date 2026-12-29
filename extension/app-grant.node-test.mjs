/**
 * Standing grants (unlocking = approval).
 *
 * What is checked is the decision "deliver, or ask the person". The decision is in pure functions in
 * `app-grant.js`, so it is tested directly with real data, and the two tests that go through delivery use
 * a **real broker daemon** and a **real loopback receiver** (no mocks. Only `chrome.storage.session` and
 * `chrome.action`, which `createHandoff` takes as arguments, are given as implementations of the same
 * contract, since these APIs do not exist outside a service worker).
 *
 * App identity is checked by comparing the executable observed by the broker (in this test the real
 * node.exe) with the hash recorded in the grant. A different hash means no automatic delivery.
 */
import "fake-indexeddb/auto";
import { tmpdir } from "node:os";
import { mkdtempSync, rmSync } from "node:fs";
import assert from "node:assert/strict";
import test from "node:test";
import { spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createServer as createTcpServer } from "node:net";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import {
  APP_DELIVERY_LOGS_KEY, APP_GRANT_PROPOSALS_KEY, AUTO_DELIVERY_LIMITS, APP_GRANT_IDLE_MS,
  AUTO_DELIVERY_TIMES_KEY, autoDeliveryDecision, identityMismatch, recordAutoDelivery, validateAppGrant, validateDeliveryLog,
} from "./app-grant.js";
import { HANDOFF_PENDING_KEY, createHandoff } from "./background/handoff.js";
import { authenticatedBrokerFetch } from "./security.js";

// The spawned daemon must not read or write the real broker state under ~/.key-vault-broker: that is the
// user's own pairing ledger and signing queue (thousands of records, slow to load at start-up).
const isolatedBrokerState = mkdtempSync(join(tmpdir(), "kv-app-grant-"));
process.once("exit", () => rmSync(isolatedBrokerState, { recursive: true, force: true }));
const isolatedBrokerEnv = {
  KV_BROKER_PAIRING_PATH: join(isolatedBrokerState, "paired-apps.json"),
  KV_BROKER_SIGNING_STATE_PATH: join(isolatedBrokerState, "signing-queue"),
};

const brokerDist = join(import.meta.dirname, "..", "broker", "dist");
const APP_ID = "fax-desktop";
const TEST_EMAIL = "fax@grant-e2e.test";
const TEST_PASSWORD = "grant-password-not-a-real-secret";
const MAIL_HOST = "sv12345.grant-e2e.test";

const NODE_SHA256 = createHash("sha256").update(await readFile(process.execPath)).digest("hex");
const OTHER_SHA256 = createHash("sha256").update("a different executable").digest("hex");

function credential(id, { username = TEST_EMAIL, path = "共有 / 業務 / FAX" } = {}) {
  return { id, title: "FAX", space: "shared", path, username, password: TEST_PASSWORD, urls: [`https://${MAIL_HOST}/webmail`], autoTypeRules: [], totp: "", idpOrigins: [] };
}

function grant(overrides = {}) {
  return validateAppGrant({
    id: randomUUID(), appId: APP_ID, appLabel: "FAX-Desktop", entryId: "entry-fax",
    purpose: "mail_account", entrySpace: "shared", createdAt: new Date().toISOString(), createdByDeviceId: "pwa-local",
    binaryPath: process.execPath, binarySha256: NODE_SHA256, ...overrides,
  });
}

const identity = { path: process.execPath, sha256: NODE_SHA256 };
const oneCandidate = [{ credential: { id: "entry-fax", space: "shared", path: "共有 / 業務 / FAX" } }];

function decide(overrides = {}) {
  return autoDeliveryDecision({
    unlocked: true, candidates: oneCandidate, grants: [grant()], appId: APP_ID, purpose: "mail_account",
    appIdentity: identity, times: [], ...overrides,
  });
}

test("a live grant for exactly one candidate delivers without asking", () => {
  const decision = decide();
  assert.equal(decision.auto, true);
  assert.equal(decision.reason, "AUTO_DELIVERED");
  assert.equal(decision.candidate.credential.id, "entry-fax");
});

test("a personal grant does not authorize an item with the same ID in the shared vault", () => {
  const grants = [grant({ entrySpace: "personal" })];
  const candidates = [{ credential: { id: "entry-fax", space: "shared" } }];
  assert.equal(decide({ grants, candidates }).reason, "GRANT_NOT_FOUND");
  assert.equal(decide({ grants: [grant({ entrySpace: undefined })], candidates }).reason, "GRANT_NOT_FOUND");
});

test("a locked vault never even reaches the grant question", () => {
  // While locked, candidates are not even counted. The caller passes none, but if it did the result is
  // LOCKED.
  const decision = decide({ unlocked: false, candidates: oneCandidate, grants: [grant()] });
  assert.equal(decision.auto, false);
  assert.equal(decision.reason, "LOCKED");
  assert.equal(decision.grant, null, "施錠中はどの grant を見たかすら返さない");
});

test("among multiple candidates only a unique matching approval permits automatic delivery", () => {
  const candidates = [...oneCandidate, { credential: { id: "entry-other", space: "shared", path: "共有 / 別" } }];
  assert.equal(decide({ candidates }).candidate?.credential.id, "entry-fax");
  assert.equal(decide({ candidates }).auto, true);
  const decision = decide({ candidates, grants: [grant(), grant({ entryId: "entry-other" })] });
  assert.equal(decision.auto, false);
  assert.equal(decision.reason, "MULTIPLE_CANDIDATES");
});

test("no candidate, no grant, and a grant for another app or entry all fall back to the human", () => {
  assert.equal(decide({ candidates: [] }).reason, "NO_CANDIDATE");
  assert.equal(decide({ grants: [] }).reason, "GRANT_NOT_FOUND");
  assert.equal(decide({ grants: [grant({ appId: "mail-thunder" })] }).reason, "GRANT_NOT_FOUND");
  assert.equal(decide({ grants: [grant({ entryId: "entry-other" })] }).reason, "GRANT_NOT_FOUND");
  assert.equal(decide({ grants: [grant({ purpose: "mail_password_rotation" })] }).reason, "GRANT_NOT_FOUND");
});

test("a revoked grant does not work, and an unused one expires after 90 days", () => {
  assert.equal(decide({ grants: [grant({ revokedAt: new Date().toISOString() })] }).reason, "GRANT_NOT_FOUND");
  const stale = new Date(Date.now() - APP_GRANT_IDLE_MS - 1000).toISOString();
  assert.equal(decide({ grants: [grant({ createdAt: stale })] }).reason, "GRANT_NOT_FOUND");
  // A grant in use stays alive: unused expiry counts from the day it was last used.
  assert.equal(decide({ grants: [grant({ createdAt: stale, lastUsedAt: new Date().toISOString() })] }).auto, true);
});

test("a grant whose entry-wide purpose is empty covers the purposes that may auto-deliver", () => {
  assert.equal(decide({ grants: [grant({ purpose: "" })] }).auto, false, "an old grant without a purpose opens nothing");
  // Purposes where two items are chosen (rotation / provision) always ask the person, even with a grant.
  assert.equal(decide({ purpose: "mail_password_rotation" }).reason, "GRANT_PURPOSE_NOT_ELIGIBLE");
  assert.equal(decide({ purpose: "mail_account_provision" }).reason, "GRANT_PURPOSE_NOT_ELIGIBLE");
  // A site login only passes one item to one site; it creates no value and does not pick two items.
  assert.equal(decide({ purpose: "site_login", grants: [grant({ purpose: "site_login" })] }).auto, true);
});

/**
 * Adding a purpose does not hand out permission.
 * `site_login` became eligible for automatic delivery under the rule that an unlocked vault means every
 * operation is approved, but **without a grant it is not automatic**.
 */
test("site_login still needs a grant, one candidate and a matching binary", () => {
  assert.equal(decide({ purpose: "site_login", grants: [] }).reason, "GRANT_NOT_FOUND");
  assert.equal(
    decide({ purpose: "site_login", grants: [grant({ purpose: "mail_account" })] }).reason,
    "GRANT_NOT_FOUND",
  );
  assert.equal(
    decide({ purpose: "site_login", grants: [grant({ purpose: "site_login" })], unlocked: false }).reason,
    "LOCKED",
  );
});

test("the rate limit hands the request back to the human instead of dropping it", () => {
  let times = [];
  for (let index = 0; index < AUTO_DELIVERY_LIMITS.perMinute; index += 1) {
    assert.equal(autoDeliveryDecision({ unlocked: true, candidates: oneCandidate, grants: [grant()], appId: APP_ID, purpose: "mail_account", appIdentity: identity, times }).auto, true, `${index + 1}件目`);
    times = recordAutoDelivery(times, APP_ID, Date.now());
  }
  assert.equal(decide({ times }).reason, "GRANT_RATE_LIMITED");
  // The limit is per appId; deliveries to another app are not affected.
  assert.equal(decide({ times, appId: "mail-thunder", grants: [grant({ appId: "mail-thunder" })] }).auto, true);
  // It recovers after one minute (up to the hourly limit).
  const aMinuteAgo = times.map((item) => ({ ...item, at: item.at - 61_000 }));
  assert.equal(decide({ times: aMinuteAgo }).auto, true);
  const hourly = Array.from({ length: AUTO_DELIVERY_LIMITS.perHour }, (_, index) => ({ appId: APP_ID, at: Date.now() - 120_000 - index }));
  assert.equal(decide({ times: hourly }).reason, "GRANT_RATE_LIMITED");
});

test("the human context explains when a request with a grant is rate limited", async (t) => {
  const { handoff, localArea, storage } = await realBroker(t, { grants: [grant()] });
  const now = Date.now();
  await localArea.set({ [AUTO_DELIVERY_TIMES_KEY]: Array.from({ length: AUTO_DELIVERY_LIMITS.perMinute }, (_, index) => ({
    appId: APP_ID, at: now - index,
  })) });
  const handoffId = randomBytes(32).toString("base64url");
  await storage.set({ [HANDOFF_PENDING_KEY]: [{ handoffId, appId: APP_ID, displayName: "FAX-Desktop",
    requestId: randomUUID(), purpose: "mail_account", match: { email: TEST_EMAIL, hosts: [MAIL_HOST] },
    appIdentity: identity, createdAt: Date.now(), expiresAt: Date.now() + 120_000 }] });

  const context = await handoff.handoffContext(handoffId);
  assert.equal(context.autoReason, "GRANT_RATE_LIMITED");
});

test("§25.10.8: a different executable under the same appId is not delivered to", () => {
  assert.equal(identityMismatch(grant(), identity), null);
  assert.equal(decide({ appIdentity: { path: process.execPath, sha256: OTHER_SHA256 } }).reason, "APP_IDENTITY_CHANGED");
  assert.equal(decide({ appIdentity: { path: "C:/other/fax-desktop.exe", sha256: NODE_SHA256 } }).reason, "APP_IDENTITY_CHANGED");
  // If identity could not be observed (unsupported OS, missing rights), do not deliver automatically: fail
  // closed.
  assert.equal(decide({ appIdentity: null }).reason, "APP_IDENTITY_UNKNOWN");
  assert.equal(decide({ grants: [grant({ binarySha256: null, binaryPath: null })] }).reason, "APP_IDENTITY_UNKNOWN");
});

test("§25.10.5: an audit record has no place to put a secret", () => {
  const record = validateDeliveryLog({
    id: randomUUID(), at: new Date().toISOString(), deviceId: "pwa-local", appId: APP_ID, appLabel: "FAX-Desktop",
    entryId: "entry-fax", entryPath: "共有 / 業務 / FAX", auto: true, result: "DELIVERED",
    password: TEST_PASSWORD, token: "leak",
  });
  assert.deepEqual(Object.keys(record).sort(), ["appId", "appLabel", "at", "auto", "deviceId", "entryId", "entryPath", "id", "result"]);
  assert.doesNotMatch(JSON.stringify(record), new RegExp(TEST_PASSWORD));
  assert.doesNotMatch(JSON.stringify(record), /leak/u);
});

// ---- Delivery through a real broker and a real receiver ----

function memoryArea() {
  const map = new Map();
  return {
    async get(keys) {
      const wanted = keys === null ? [...map.keys()] : Array.isArray(keys) ? keys : [keys];
      return Object.fromEntries(wanted.filter((key) => map.has(key)).map((key) => [key, map.get(key)]));
    },
    async set(items) { for (const [key, value] of Object.entries(items)) map.set(key, value); },
    async remove(keys) { for (const key of Array.isArray(keys) ? keys : [keys]) map.delete(key); },
  };
}

function silentAction() {
  const state = { text: null, colour: null, title: null };
  return { state, async setBadgeText({ text }) { state.text = text; }, async setBadgeBackgroundColor({ color }) { state.colour = color; }, async setTitle({ title }) { state.title = title; } };
}

async function freePort() {
  const server = createTcpServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

/** The receiver of the handoff contract. It really verifies the HMAC and keeps the body it received. */
function startReceiver(deliverKey, protectedMode, afterDelivery) {
  const deliveries = []; const rejections = [];
  const server = createServer((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      const body = Buffer.concat(chunks);
      const handoffId = String(request.headers["x-kv-handoff"] ?? "");
      if (protectedMode) {
        const binding = { appId: APP_ID, handoffId, requestId: String(request.headers["x-kv-request"] ?? "") };
        const envelope = JSON.parse(body.toString("utf8"));
        const now = Date.now();
        const cleartext = protectedMode.openDelivery(deliverKey, binding, envelope, now, now + 60_000);
        if (request.headers["x-kv-delivery-protocol"] !== "2" || !cleartext) {
          rejections.push("ciphertext");
          response.writeHead(403).end(); return;
        }
        deliveries.push(JSON.parse(cleartext.toString("utf8")));
        if (afterDelivery) { afterDelivery(request, response); return; }
        response.writeHead(200, { "content-type": "application/json" });
        response.end(JSON.stringify(protectedMode.forged ? { accepted: true } : protectedMode.signReceipt(deliverKey, binding, envelope)));
        return;
      }
      deliveries.push(body.toString("utf8"));
      response.writeHead(200, { "content-type": "application/json" }); response.end('{"accepted":true}');
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port, deliveries, rejections })));
}

async function healthy(port) {
  try { return (await fetch(`http://127.0.0.1:${port}/v1/health`)).ok; } catch { return false; }
}

async function waitFor(condition, message, timeoutMs = 15_000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    const value = await condition();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(message);
}

/** Starts a real daemon, a real receiver and real challenge authentication, and returns `createHandoff`. */
async function realBroker(t, { grants, encrypted = true, forged = false, afterDelivery, generatePassword }) {
  const port = await freePort();
  const tokenText = randomBytes(32).toString("base64url");
  const daemon = spawn(process.execPath, [join(brokerDist, "daemon.js")], {
    env: { ...process.env, ...isolatedBrokerEnv, KV_BROKER_TOKEN: tokenText, KV_BROKER_PORT: String(port) },
    stdio: ["ignore", "ignore", "pipe"], windowsHide: true,
  });
  let stderr = "";
  daemon.stderr.on("data", (chunk) => { stderr += String(chunk).slice(-2000); });
  t.after(() => { daemon.kill(); });
  await waitFor(() => healthy(port), `broker daemon did not start: ${stderr}`);

  const { decodeBrokerToken } = await import(pathToFileURL(join(brokerDist, "config.js")));
  const { authenticatedBrokerCall } = await import(pathToFileURL(join(brokerDist, "challenge-client.js")));
  const config = { port, token: decodeBrokerToken(tokenText) };
  const asApp = async (path, method = "GET", body) => {
    const reply = await authenticatedBrokerCall(config, path, method, body === undefined ? "" : JSON.stringify(body));
    return { status: reply.status, body: reply.bodyText ? JSON.parse(reply.bodyText) : undefined };
  };
  const deliverKey = randomBytes(32);
  const protectedMode = encrypted ? { ...await import(pathToFileURL(join(brokerDist, "protected-delivery.js"))), forged } : null;
  const receiver = await startReceiver(deliverKey, protectedMode, afterDelivery);
  t.after(() => new Promise((resolve) => receiver.server.close(resolve)));
  const registered = await asApp("/v1/apps/register", "POST", {
    appId: APP_ID, displayName: "FAX-Desktop",
    deliverUrl: `http://127.0.0.1:${receiver.port}/v1/keyvault/deliver`,
    deliverKeyB64: deliverKey.toString("base64url"), expiresAt: Date.now() + 60 * 60 * 1000,
    ...(encrypted ? { deliveryProtocol: 2 } : {}),
  });
  assert.equal(registered.status, 200, JSON.stringify(registered.body));

  const session = { credentials: [credential("entry-fax")], appGrants: grants, expiresAt: Date.now() + 5 * 60_000 };
  let liveSession = session;
  let onSessionRead = null;
  const storage = memoryArea(); const localArea = memoryArea(); const action = silentAction();
  const baseUrl = `http://127.0.0.1:${port}`;
  const { handoffCandidates, usernameHint, isValidIntegrationToken, isLoopbackDeliverUrl } = await import("./security.js");
  const worker = (sessionArea) => createHandoff({
    brokerFetch: async (path, init = {}) => {
      const response = await authenticatedBrokerFetch(baseUrl, tokenText, path, init);
      if (!response.ok) throw new Error(`BROKER_HTTP_${response.status}`);
      return response;
    },
    getLiveSession: async () => { onSessionRead?.(); return liveSession; },
    getSettings: async () => ({ aiBrokerEnabled: true }),
    aiPendingKey: "pendingAiRequests",
    handoffCandidates, usernameHint, isValidIntegrationToken, isLoopbackDeliverUrl,
    generateMailboxPassword: generatePassword ?? (() => { throw new Error("mail_account handoff must not generate a password"); }),
    getAppGrants: async () => session.appGrants,
    storage: sessionArea, localStorageArea: localArea, action,
  });
  const handoff = worker(storage);
  // Closing the browser empties chrome.storage.session and keeps chrome.storage.local.
  const restartBrowser = () => worker(memoryArea());
  return { asApp, handoff, restartBrowser, receiver, storage, localArea, action, registered: registered.body,
    session, setLiveSession: value => { liveSession = value; }, setOnSessionRead: callback => { onSessionRead = callback; } };
}

function handoffRequest() {
  return {
    requestId: randomUUID(), purpose: "mail_account",
    match: { email: TEST_EMAIL, hosts: [MAIL_HOST] }, expiresAt: Date.now() + 120_000,
  };
}

test("encrypts the selected credential and requires an authenticated receipt", async (t) => {
  for (const forged of [false, true]) {
    const { asApp, handoff, receiver } = await realBroker(t, { grants: [grant()], forged });
    const created = await asApp(`/v1/apps/${APP_ID}/handoff`, "POST", handoffRequest());
    assert.equal(created.status, 202);
    await handoff.pollAppHandoffs();
    const status = await asApp(`/v1/apps/${APP_ID}/handoff/${created.body.handoffId}`);
    assert.equal(status.body.state, forged ? "FAILED" : "DELIVERED");
    if (forged) assert.equal(status.body.errorCode, "DELIVER_REJECTED");
    assert.equal(receiver.deliveries.length, 1);
    assert.deepEqual(receiver.rejections, []);
  }
});

test("an app that cannot receive an encrypted delivery gets nothing, and its request ends", async (t) => {
  const { asApp, handoff, receiver } = await realBroker(t, { grants: [grant()], encrypted: false });
  const created = await asApp(`/v1/apps/${APP_ID}/handoff`, "POST", handoffRequest());
  assert.equal(created.status, 202);
  assert.deepEqual(await handoff.pollAppHandoffs(), []);
  assert.deepEqual(receiver.deliveries, []);
  const status = await asApp(`/v1/apps/${APP_ID}/handoff/${created.body.handoffId}`);
  assert.equal(status.body.state, "DENIED");
});

test("a grant that names the real executable delivers with no popup, and the audit log records it", async (t) => {
  // The broker observes this test process's executable (node). The grant records the same one.
  const { asApp, handoff, receiver, storage, localArea } = await realBroker(t, { grants: [grant()] });
  const created = await asApp(`/v1/apps/${APP_ID}/handoff`, "POST", handoffRequest());
  assert.equal(created.status, 202, JSON.stringify(created.body));

  const remaining = await handoff.pollAppHandoffs();
  assert.deepEqual(remaining, [], "自動配送された依頼は人の承認待ちに残らない");
  assert.equal(receiver.deliveries.length, 1, "popup を出さずに受け口へ届く");
  assert.deepEqual(receiver.deliveries[0].credential, { username: TEST_EMAIL, password: TEST_PASSWORD, totpSeed: null });
  assert.deepEqual(receiver.rejections, []);
  const state = await asApp(`/v1/apps/${APP_ID}/handoff/${created.body.handoffId}`);
  assert.equal(state.body.state, "DELIVERED");
  assert.deepEqual((await storage.get(HANDOFF_PENDING_KEY))[HANDOFF_PENDING_KEY], []);

  const logs = (await localArea.get(APP_DELIVERY_LOGS_KEY))[APP_DELIVERY_LOGS_KEY];
  assert.equal(logs.length, 1);
  assert.equal(logs[0].auto, true);
  assert.equal(logs[0].result, "DELIVERED");
  assert.equal(logs[0].entryPath, "共有 / 業務 / FAX");
  assert.doesNotMatch(JSON.stringify(logs), new RegExp(TEST_PASSWORD), "監査ログに秘密値は入らない");
  assert.doesNotMatch(JSON.stringify(logs), new RegExp(TEST_EMAIL.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")), "監査ログに ID も入らない");
  // A proposal arises only when the person ticks it. Automatic delivery creates no new grant.
  assert.deepEqual((await localArea.get(APP_GRANT_PROPOSALS_KEY))[APP_GRANT_PROPOSALS_KEY] ?? [], []);
});

test("first delivery waits for approval, then a matching grant permits delivery until revoked", async (t) => {
  const { asApp, handoff, receiver, session, localArea } = await realBroker(t, { grants: [] });
  const path = `/v1/apps/${APP_ID}/handoff`;
  const first = await asApp(path, "POST", handoffRequest());
  assert.equal(first.status, 202);
  assert.equal((await handoff.pollAppHandoffs()).length, 1);
  assert.equal(receiver.deliveries.length, 0);
  const context = await handoff.handoffContext(first.body.handoffId);
  assert.equal(context.autoReason, "GRANT_NOT_FOUND");
  assert.equal(context.canRemember, true);
  assert.deepEqual(await handoff.approveAppHandoff(first.body.handoffId, context.selectionId, context.candidates[0].id, "", true), { ok: true });
  const proposals = (await localArea.get(APP_GRANT_PROPOSALS_KEY))[APP_GRANT_PROPOSALS_KEY];
  assert.equal(proposals.length, 1);
  assert.equal(proposals[0].entryId, "entry-fax");
  assert.equal(proposals[0].entrySpace, "shared");

  session.appGrants = [grant({ binarySha256: proposals[0].binarySha256, binaryPath: proposals[0].binaryPath })];
  assert.equal((await asApp(path, "POST", handoffRequest())).status, 202);
  assert.deepEqual(await handoff.pollAppHandoffs(), []);
  assert.equal(receiver.deliveries.length, 2);

  session.appGrants[0].revokedAt = new Date().toISOString();
  assert.equal((await asApp(path, "POST", handoffRequest())).status, 202);
  assert.equal((await handoff.pollAppHandoffs()).length, 1);
  assert.equal(receiver.deliveries.length, 2);
});

test("a grant recorded against another binary requires approval again", async (t) => {
  const { asApp, handoff, receiver } = await realBroker(t, { grants: [grant({ binarySha256: OTHER_SHA256 })] });
  const created = await asApp(`/v1/apps/${APP_ID}/handoff`, "POST", handoffRequest());
  assert.equal(created.status, 202);
  assert.equal((await handoff.pollAppHandoffs()).length, 1);
  assert.equal(receiver.deliveries.length, 0);
  assert.equal((await handoff.handoffContext(created.body.handoffId)).autoReason, "APP_IDENTITY_CHANGED");
});

async function humanChoiceOfTwo(t) {
  const harness = await realBroker(t, { grants: [] });
  harness.setLiveSession({ ...harness.session, credentials: [...harness.session.credentials, credential("entry-fax-copy", { path: "共有 / 別のFAX" })] });
  const created = await harness.asApp(`/v1/apps/${APP_ID}/handoff`, "POST", handoffRequest());
  const pending = await harness.handoff.pollAppHandoffs();
  assert.equal(pending.length, 1, "候補が 2 件なので人の選択へ");
  const context = await harness.handoff.handoffContext(created.body.handoffId);
  assert.equal(context.autoReason, "MULTIPLE_CANDIDATES");
  assert.equal(context.canRemember, true);
  return { ...harness, created, context };
}

test("the approval remembers only the item the person selects", async (t) => {
  const { handoff, receiver, localArea, created, context } = await humanChoiceOfTwo(t);
  assert.deepEqual(await handoff.approveAppHandoff(created.body.handoffId, context.selectionId, context.candidates[0].id, "", true), { ok: true });
  assert.equal(receiver.deliveries.length, 1);
  const proposals = (await localArea.get(APP_GRANT_PROPOSALS_KEY))[APP_GRANT_PROPOSALS_KEY];
  assert.deepEqual(proposals.map(item => item.entryId), ["entry-fax"]);
  const logs = (await localArea.get(APP_DELIVERY_LOGS_KEY))[APP_DELIVERY_LOGS_KEY];
  assert.equal(logs[0].auto, false, "人が押した配送は auto ではない");
  assert.doesNotMatch(JSON.stringify(logs), new RegExp(TEST_PASSWORD));
});

test("a context from an older popup cannot approve a newer candidate list", async (t) => {
  const { handoff, receiver, storage, session, setLiveSession } = await realBroker(t, { grants: [] });
  const handoffId = randomBytes(32).toString("base64url");
  await storage.set({ [HANDOFF_PENDING_KEY]: [{ handoffId, appId: APP_ID, displayName: "FAX-Desktop",
    requestId: randomUUID(), purpose: "mail_account", match: { email: TEST_EMAIL, hosts: [MAIL_HOST] },
    createdAt: Date.now(), expiresAt: Date.now() + 120_000 }] });
  const oldContext = await handoff.handoffContext(handoffId);
  setLiveSession({ ...session, credentials: [...session.credentials, credential("entry-fax-copy", { path: "共有 / 別のFAX" })] });
  const currentContext = await handoff.handoffContext(handoffId);

  assert.notEqual(oldContext.selectionId, currentContext.selectionId);
  const stale = await handoff.approveAppHandoff(handoffId, oldContext.selectionId, oldContext.candidates[0].id, "", false);
  assert.deepEqual(stale, { ok: false, error: "CANDIDATE_MISMATCH" });
  assert.equal(receiver.deliveries.length, 0);
  assert.equal(currentContext.candidates.length, 2, "最新画面は変更後の候補一覧を示す");
  assert.equal((await storage.get(HANDOFF_PENDING_KEY))[HANDOFF_PENDING_KEY][0]?.handoffId, handoffId);
});

test("locking after display clears the in-memory approval snapshot", async (t) => {
  const { handoff, receiver, storage, session, setLiveSession } = await realBroker(t, { grants: [] });
  const handoffId = randomBytes(32).toString("base64url");
  await storage.set({ [HANDOFF_PENDING_KEY]: [{ handoffId, appId: APP_ID, displayName: "FAX-Desktop",
    requestId: randomUUID(), purpose: "mail_account", match: { email: TEST_EMAIL, hosts: [MAIL_HOST] },
    createdAt: Date.now(), expiresAt: Date.now() + 120_000 }] });
  const context = await handoff.handoffContext(handoffId);

  setLiveSession(null);
  assert.deepEqual(await handoff.handoffContext(handoffId), { ok: false, error: "LOCKED" });
  setLiveSession(session);
  assert.deepEqual(await handoff.approveAppHandoff(handoffId, context.selectionId, context.candidates[0].id, "", false),
    { ok: false, error: "CANDIDATE_MISMATCH" });
  assert.equal(receiver.deliveries.length, 0);
});

test("a queued approval rechecks the live vault after it acquires the record slot", async (t) => {
  const { handoff, receiver, localArea, storage, setLiveSession, setOnSessionRead } = await realBroker(t, { grants: [] });
  const handoffId = randomBytes(32).toString("base64url");
  await storage.set({ [HANDOFF_PENDING_KEY]: [{ handoffId, appId: APP_ID, displayName: "FAX-Desktop",
    requestId: randomUUID(), purpose: "mail_account", match: { email: TEST_EMAIL, hosts: [MAIL_HOST] },
    createdAt: Date.now(), expiresAt: Date.now() + 120_000 }] });
  const context = await handoff.handoffContext(handoffId);

  const originalGet = localArea.get.bind(localArea);
  let entered;
  const started = new Promise(resolve => { entered = resolve; });
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  let hold = true;
  localArea.get = async keys => {
    if (hold) { hold = false; entered(); await gate; }
    return originalGet(keys);
  };
  const precedingReceipt = handoff.ackGrantRecords({ proposalIds: [], logIds: [] });
  await started;
  let readSession;
  const sessionRead = new Promise(resolve => { readSession = resolve; });
  setOnSessionRead(readSession);
  const approval = handoff.approveAppHandoff(handoffId, context.selectionId, context.candidates[0].id, "", false);
  await sessionRead;
  setLiveSession(null);
  release();
  await precedingReceipt;
  assert.deepEqual(await approval, { ok: false, error: "LOCKED" });
  assert.equal(receiver.deliveries.length, 0, "credentials from the pre-lock selection must not be delivered");
  assert.equal((await storage.get(HANDOFF_PENDING_KEY))[HANDOFF_PENDING_KEY][0]?.handoffId, handoffId);
});

test("a queued human approval cannot deliver a changed credential snapshot", async (t) => {
  const { handoff, receiver, localArea, storage, session, setLiveSession, setOnSessionRead } = await realBroker(t, { grants: [] });
  const handoffId = randomBytes(32).toString("base64url");
  await storage.set({ [HANDOFF_PENDING_KEY]: [{ handoffId, appId: APP_ID, displayName: "FAX-Desktop",
    requestId: randomUUID(), purpose: "mail_account", match: { email: TEST_EMAIL, hosts: [MAIL_HOST] },
    createdAt: Date.now(), expiresAt: Date.now() + 120_000 }] });
  const context = await handoff.handoffContext(handoffId);
  const originalGet = localArea.get.bind(localArea);
  let entered;
  const started = new Promise(resolve => { entered = resolve; });
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  let hold = true;
  localArea.get = async keys => { if (hold) { hold = false; entered(); await gate; } return originalGet(keys); };
  const precedingReceipt = handoff.ackGrantRecords({ proposalIds: [], logIds: [] });
  await started;
  let readSession;
  const sessionRead = new Promise(resolve => { readSession = resolve; });
  setOnSessionRead(readSession);
  const approval = handoff.approveAppHandoff(handoffId, context.selectionId, context.candidates[0].id, "", false);
  await sessionRead;
  setLiveSession({ ...session, credentials: [{ ...session.credentials[0], password: "changed-after-display" }] });
  release();
  await precedingReceipt;
  assert.deepEqual(await approval, { ok: false, error: "CANDIDATE_MISMATCH" });
  assert.equal(receiver.deliveries.length, 0);
  assert.equal((await storage.get(HANDOFF_PENDING_KEY))[HANDOFF_PENDING_KEY][0]?.handoffId, handoffId);
});

test("a queued approval rejects candidates added while it waits for the record slot", async (t) => {
  const { handoff, receiver, localArea, storage, session, setLiveSession, setOnSessionRead } = await realBroker(t, { grants: [] });
  const handoffId = randomBytes(32).toString("base64url");
  await storage.set({ [HANDOFF_PENDING_KEY]: [{ handoffId, appId: APP_ID, displayName: "FAX-Desktop",
    requestId: randomUUID(), purpose: "mail_account", match: { email: TEST_EMAIL, hosts: [MAIL_HOST] },
    createdAt: Date.now(), expiresAt: Date.now() + 120_000 }] });
  const context = await handoff.handoffContext(handoffId);
  const originalGet = localArea.get.bind(localArea);
  let entered;
  const started = new Promise(resolve => { entered = resolve; });
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  let hold = true;
  localArea.get = async keys => { if (hold) { hold = false; entered(); await gate; } return originalGet(keys); };
  const precedingReceipt = handoff.ackGrantRecords({ proposalIds: [], logIds: [] });
  await started;
  let readSession;
  const sessionRead = new Promise(resolve => { readSession = resolve; });
  setOnSessionRead(readSession);
  const approval = handoff.approveAppHandoff(handoffId, context.selectionId, context.candidates[0].id, "", false);
  await sessionRead;
  setLiveSession({ ...session, credentials: [...session.credentials, credential("entry-fax-copy", { path: "共有 / 別のFAX" })] });
  release();
  await precedingReceipt;
  assert.deepEqual(await approval, { ok: false, error: "CANDIDATE_MISMATCH" });
  assert.equal(receiver.deliveries.length, 0);
});

async function rotateOnce(t, afterDelivery, { breakKeyStore = false } = {}) {
  const { generateMailboxPassword } = await import("./password-rotation.js");
  const harness = await realBroker(t, { grants: [], afterDelivery, generatePassword: generateMailboxPassword });
  const apiCredential = { ...credential("entry-api", { username: "server-id" }), urls: ["https://api.xserver.ne.jp"] };
  harness.setLiveSession({ ...harness.session, credentials: [...harness.session.credentials, apiCredential] });
  const created = await harness.asApp(`/v1/apps/${APP_ID}/handoff`, "POST", { ...handoffRequest(), purpose: "mail_password_rotation" });
  assert.equal(created.status, 202, JSON.stringify(created.body));
  await harness.handoff.pollAppHandoffs();
  const context = await harness.handoff.handoffContext(created.body.handoffId);
  const keyStore = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
  if (breakKeyStore) delete globalThis.indexedDB;
  let result;
  try {
    result = await harness.handoff.approveAppHandoff(created.body.handoffId, context.selectionId, context.candidates[0].id, context.apiCandidates[0].id);
  } finally { Object.defineProperty(globalThis, "indexedDB", keyStore); }
  assert.equal(harness.receiver.deliveries.length, breakKeyStore ? 0 : 1, "the app received the new password");
  return { ...harness, result, delivered: harness.receiver.deliveries[0], records: (await harness.handoff.rotationRecords()).records };
}

test("a rotation whose answer is lost keeps the new password, because the app may already have applied it", async (t) => {
  const lost = {
    dropped: (request) => request.socket.destroy(),
    unreadable: (_request, response) => { response.writeHead(200); response.end("not json"); },
    unsigned: (_request, response) => { response.writeHead(200); response.end('{"accepted":false}'); },
    crashed: (_request, response) => { response.writeHead(500); response.end(); },
  };
  for (const [name, afterDelivery] of Object.entries(lost)) {
    const { result, delivered, records } = await rotateOnce(t, afterDelivery);
    assert.equal(result.ok, false, name);
    assert.equal(records.length, 1, name);
    assert.ok(JSON.stringify(delivered).includes(JSON.stringify(records[0].newPassword)), name);
  }
});


test("a new password the vault has not taken yet survives closing the browser, and is never readable on disk", async (t) => {
  const { result, records, localArea, restartBrowser } = await rotateOnce(t);
  assert.deepEqual(result, { ok: true });
  assert.equal(records.length, 1);
  assert.equal(JSON.stringify(await localArea.get(null)).includes(records[0].newPassword), false);

  const reopened = restartBrowser();
  assert.deepEqual((await reopened.rotationRecords()).records, records);

  // Once the vault holds the value, nothing that can be opened again stays behind.
  assert.deepEqual(await reopened.ackRotationRecords([{ handoffId: records[0].handoffId, outcome: null }]), { ok: true });
  const after = (await restartBrowser().rotationRecords()).records;
  assert.deepEqual(after.map(record => record.newPassword), [null]);
  assert.equal("rotationStagedSealed" in await localArea.get(null), false);
});

test("a sealed new password that was changed on disk is not used", async (t) => {
  const { localArea, restartBrowser } = await rotateOnce(t);
  const { rotationStagedSealed: sealed } = await localArea.get("rotationStagedSealed");
  const first = sealed.ciphertext[0] === "A" ? "B" : "A";
  await localArea.set({ rotationStagedSealed: { ...sealed, ciphertext: first + sealed.ciphertext.slice(1) } });
  assert.deepEqual((await restartBrowser().rotationRecords()).records, []);
});

test("a new password that cannot be kept safely is not sent to the app", async (t) => {
  const { result, delivered, records } = await rotateOnce(t, undefined, { breakKeyStore: true });
  assert.deepEqual(result, { ok: false, error: "INTERNAL_ERROR" });
  assert.equal(delivered, undefined);
  assert.deepEqual(records, []);
});

test("a rotation the app clearly refused drops the new password", async (t) => {
  for (const afterDelivery of [
    (_request, response) => { response.writeHead(403); response.end('{"accepted":false}'); },
  ]) {
    const { result, records } = await rotateOnce(t, afterDelivery);
    assert.deepEqual(result, { ok: false, error: "DELIVER_REJECTED" });
    assert.deepEqual(records, []);
  }
});
