/**
 * A locked vault must hold a local-app request, not kill it.
 *
 * The old behaviour failed every request in the second it arrived, so a mailbox
 * registration could only succeed if the vault happened to be open at that exact
 * moment -- and the 5 minute auto-lock made that the exception rather than the rule.
 *
 * Nothing here is stood in for except the two browser APIs that do not exist outside
 * a service worker (`chrome.storage.session`, `chrome.action`), which `createHandoff`
 * takes as parameters for this reason. The broker is the real daemon on a real
 * loopback port, reached through the extension's own authenticated fetch, and the
 * requests are made by the real local-client challenge code Mail-Thunder uses.
 */
import { tmpdir } from "node:os";
import { mkdtempSync, rmSync } from "node:fs";
import assert from "node:assert/strict";
import test from "node:test";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { randomBytes, randomUUID } from "node:crypto";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { HANDOFF_PENDING_KEY, createHandoff } from "./background/handoff.js";
import { authenticatedBrokerFetch } from "./security.js";

// The spawned daemon must not read or write the real broker state under ~/.key-vault-broker: that is the
// user's own pairing ledger and signing queue (thousands of records, slow to load at start-up).
const isolatedBrokerState = mkdtempSync(join(tmpdir(), "kv-handoff-lock-"));
process.once("exit", () => rmSync(isolatedBrokerState, { recursive: true, force: true }));
const isolatedBrokerEnv = {
  KV_BROKER_PAIRING_PATH: join(isolatedBrokerState, "paired-apps.json"),
  KV_BROKER_SIGNING_STATE_PATH: join(isolatedBrokerState, "signing-queue"),
};

const brokerDist = join(import.meta.dirname, "..", "broker", "dist");
const APP_ID = "mail-thunder";
const TEST_EMAIL = "held@mail.example.test";

/** A real, in-memory `chrome.storage.session`: same get/set/remove contract, no persistence. */
function sessionStorage() {
  const map = new Map();
  return {
    async get(keys) {
      const wanted = Array.isArray(keys) ? keys : [keys];
      return Object.fromEntries(wanted.filter((key) => map.has(key)).map((key) => [key, map.get(key)]));
    },
    async set(items) { for (const [key, value] of Object.entries(items)) map.set(key, value); },
    async remove(keys) { for (const key of Array.isArray(keys) ? keys : [keys]) map.delete(key); },
  };
}

function recordingAction() {
  const state = { text: null, colour: null, title: null };
  return {
    state,
    async setBadgeText({ text }) { state.text = text; },
    async setBadgeBackgroundColor({ color }) { state.colour = color; },
    async setTitle({ title }) { state.title = title; },
  };
}

async function freePort() {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

async function healthy(port) {
  try {
    const response = await fetch(`http://127.0.0.1:${port}/v1/health`, { headers: { Accept: "application/json" } });
    return response.ok;
  } catch { return false; }
}

async function waitFor(condition, message, timeoutMs = 10_000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (await condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(message);
}

test("a request that arrives at a locked vault is held until it can be approved", async (t) => {
  const port = await freePort();
  const tokenText = randomBytes(32).toString("base64url");
  // No KV_BROKER_EXTENSION_ORIGIN: this process is the extension client, and without a browser
  // there is no Origin header to send. The broker only enforces the origin when it is configured.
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
  const localConfig = { port, token: decodeBrokerToken(tokenText) };
  const asMailThunder = async (path, method = "GET", body) => {
    const reply = await authenticatedBrokerCall(localConfig, path, method, body === undefined ? "" : JSON.stringify(body));
    return { status: reply.status, body: reply.bodyText ? JSON.parse(reply.bodyText) : undefined };
  };

  const registered = await asMailThunder("/v1/apps/register", "POST", {
    appId: APP_ID, displayName: "Mail-Thunder",
    deliverUrl: `http://127.0.0.1:${await freePort()}/v1/keyvault/deliver`,
    deliverKeyB64: randomBytes(32).toString("base64url"),
    expiresAt: Date.now() + 60 * 60 * 1000,
  });
  assert.equal(registered.status, 200, JSON.stringify(registered.body));

  const storage = sessionStorage();
  const action = recordingAction();
  const baseUrl = `http://127.0.0.1:${port}`;
  const handoff = createHandoff({
    brokerFetch: async (path, init = {}) => {
      const response = await authenticatedBrokerFetch(baseUrl, tokenText, path, init);
      if (!response.ok) throw new Error(`BROKER_HTTP_${response.status}`);
      return response;
    },
    // Locked for the whole test: this is the state the defect was about.
    getLiveSession: async () => null,
    getSettings: async () => ({ aiBrokerEnabled: true }),
    aiPendingKey: "pendingAiRequests",
    handoffCandidates: () => { throw new Error("candidates must not be counted while locked"); },
    usernameHint: (value) => value,
    isValidIntegrationToken: () => true,
    isLoopbackDeliverUrl: () => true,
    generateMailboxPassword: () => { throw new Error("no password may be generated while locked"); },
    storage, localStorageArea: sessionStorage(), action,
  });

  const requestId = randomUUID();
  const created = await asMailThunder(`/v1/apps/${APP_ID}/handoff`, "POST", {
    requestId, purpose: "mail_account",
    match: { email: TEST_EMAIL, hosts: ["imap.mail.example.test"] },
    expiresAt: Date.now() + 120_000,
  });
  assert.equal(created.status, 202, JSON.stringify(created.body));
  const handoffId = created.body.handoffId;

  const held = await handoff.pollAppHandoffs();
  assert.equal(held.length, 1, "the request must survive the poll that found the vault locked");
  assert.equal(held[0].handoffId, handoffId);
  const stored = await storage.get(HANDOFF_PENDING_KEY);
  assert.equal(stored[HANDOFF_PENDING_KEY].length, 1, "and it must still be in storage for the next unlock");

  const status = await asMailThunder(`/v1/apps/${APP_ID}/handoff/${handoffId}`);
  assert.equal(status.body?.state, "PENDING_LOCAL_APPROVAL", "the app must not be told it failed while it can still succeed");
  assert.equal(status.body?.candidateCount, null, "a locked vault counts nothing");

  assert.equal(action.state.text, "1");
  assert.match(action.state.title, /解錠/u, "the tooltip has to say the vault must be opened");
  assert.equal(action.state.colour, "#b3261e");
});

test("a held request is reported LOCKED before its own time runs out", async (t) => {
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
  const localConfig = { port, token: decodeBrokerToken(tokenText) };
  const asMailThunder = async (path, method = "GET", body) => {
    const reply = await authenticatedBrokerCall(localConfig, path, method, body === undefined ? "" : JSON.stringify(body));
    return { status: reply.status, body: reply.bodyText ? JSON.parse(reply.bodyText) : undefined };
  };
  await asMailThunder("/v1/apps/register", "POST", {
    appId: APP_ID, displayName: "Mail-Thunder",
    deliverUrl: `http://127.0.0.1:${await freePort()}/v1/keyvault/deliver`,
    deliverKeyB64: randomBytes(32).toString("base64url"),
    expiresAt: Date.now() + 60 * 60 * 1000,
  });

  const storage = sessionStorage();
  const baseUrl = `http://127.0.0.1:${port}`;
  const handoff = createHandoff({
    brokerFetch: async (path, init = {}) => {
      const response = await authenticatedBrokerFetch(baseUrl, tokenText, path, init);
      if (!response.ok) throw new Error(`BROKER_HTTP_${response.status}`);
      return response;
    },
    getLiveSession: async () => null,
    getSettings: async () => ({ aiBrokerEnabled: true }),
    aiPendingKey: "pendingAiRequests",
    handoffCandidates: () => [],
    usernameHint: (value) => value,
    isValidIntegrationToken: () => true,
    isLoopbackDeliverUrl: () => true,
    generateMailboxPassword: () => { throw new Error("no password may be generated while locked"); },
    storage, localStorageArea: sessionStorage(), action: recordingAction(),
  });

  // Inside the reporting margin from the start: nobody could open the vault in time, so the app is
  // told the cause now rather than being left to read "expired" after the broker drops it.
  const created = await asMailThunder(`/v1/apps/${APP_ID}/handoff`, "POST", {
    requestId: randomUUID(), purpose: "mail_account",
    match: { email: TEST_EMAIL, hosts: ["imap.mail.example.test"] },
    expiresAt: Date.now() + 6_000,
  });
  assert.equal(created.status, 202, JSON.stringify(created.body));

  const remaining = await handoff.pollAppHandoffs();
  assert.deepEqual(remaining, [], "a request this close to expiry is not worth holding");
  const status = await asMailThunder(`/v1/apps/${APP_ID}/handoff/${created.body.handoffId}`);
  assert.equal(status.body?.state, "FAILED");
  assert.equal(status.body?.errorCode, "LOCKED", "the app must hear the actual cause, not just a timeout");
});
