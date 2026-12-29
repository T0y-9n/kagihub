// Red-team e2e (attack 6): can a page that is not the vault app talk to the extension's external API?
//
// The manifest lets every https page call chrome.runtime.sendMessage(extensionId, ...), so the only
// gate is the origin check in background.js (onMessageExternal). This drives a real Chromium with the
// real extension and sends the vault-only messages from:
//   - a stranger https origin,
//   - lookalike origins (the app host as a subdomain of another site, another port, plain http),
//   - a stranger iframe embedded inside the real app page,
// and checks each one is refused and that nothing it sent changed the extension's state.
// The real app origin is the control: the same calls from it must be accepted.
//
// Pages are served from memory with the DevTools Fetch domain; nothing goes to the network. The browser
// goes through the loopback test proxy, which refuses 127.0.0.1:7341, so the extension's start-up
// bootstrap can never reach a live broker on this PC.

import assert from "node:assert/strict";
import { createServer } from "node:net";
import { attach, evaluate, launchChromium, makeCheckpoint, openTarget, retry } from "./harness.mjs";
import { startLoopbackTestProxy } from "./loopback-test-proxy.mjs";

const APP_ORIGIN = "https://kv-app-redteam.test";
const STRANGERS = [
  "https://evil-redteam.test",
  "https://kv-app-redteam.test.evil-redteam.test",
  "https://kv-app-redteam.test:8443",
];
const PLAIN_HTTP = "http://kv-app-redteam.test";
const FRAME_ORIGIN = "https://frame-redteam.test";
const checkpoint = makeCheckpoint("spoof-redteam-e2e");

// Every vault-only message the extension answers from outside. Values are test values made here.
const ATTACK_MESSAGES = [
  { type: "KV_SYNC_SESSION", credentials: [{ id: "redteam-entry", title: "攻めの試験", space: "personal", path: "個人 / 試験",
    username: "redteam-user", password: "redteam-not-a-secret", urls: ["https://site-redteam.test/login"], idpOrigins: [], autoTypeRules: [] }],
    expiresAt: Date.now() + 60_000 },
  { type: "KV_LOCK" },
  { type: "KV_ROTATION_RECORDS", receiptVersion: 1 },
  { type: "KV_ROTATION_ACK", records: [] },
  { type: "KV_APP_GRANT_RECORDS" },
  { type: "KV_APP_GRANT_ACK", records: [] },
  { type: "KV_APP_PAIRED_LIST" },
  { type: "KV_APP_PAIRED_REVOKE", appId: "mail-thunder" },
  { type: "KV_USE_ONLY_FILL_KEY_PUBLIC" },
  { type: "KV_USE_ONLY_CATALOG", catalog: [] },
  { type: "KV_MACRO_PROPOSALS" },
  { type: "KV_MACRO_ACK", proposalIds: [] },
  { type: "KV_PASSWORD_CAPTURE_SESSION" },
  { type: "KV_PASSWORD_CAPTURE_LIST" },
  { type: "KV_SITE_ROTATION_PREPARE" },
  { type: "KV_SITE_ROTATION_FILL" },
];

function frameHtml(extensionId) {
  // The stranger frame sends every message itself and reports the answers to whoever embeds it.
  return `<!doctype html><html><body>frame<script>
const messages = ${JSON.stringify(ATTACK_MESSAGES)};
(async () => {
  const answers = [];
  for (const message of messages) {
    answers.push(await new Promise(resolve => {
      try { chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, message, answer => resolve(answer ?? { lastError: chrome.runtime.lastError?.message ?? "none" })) }
      catch (error) { resolve({ thrown: String(error) }) }
    }));
  }
  parent.postMessage({ redteamAnswers: answers }, "*");
})();
</script></body></html>`;
}

function appHtml(withFrame) {
  return `<!doctype html><html><body>vault<script>
window.__frameAnswers = null;
addEventListener("message", event => { if (event.origin === ${JSON.stringify(FRAME_ORIGIN)} && event.data?.redteamAnswers) window.__frameAnswers = event.data.redteamAnswers });
</script>${withFrame ? `<iframe src="${FRAME_ORIGIN}/frame"></iframe>` : ""}</body></html>`;
}

function serve(client, extensionId) {
  client.on("Fetch.requestPaused", (event) => {
    const url = new URL(event.request.url);
    const body = url.origin === FRAME_ORIGIN ? frameHtml(extensionId)
      : appHtml(url.origin === APP_ORIGIN && url.pathname === "/framed");
    void client.send("Fetch.fulfillRequest", {
      requestId: event.requestId, responseCode: 200,
      responseHeaders: [{ name: "Content-Type", value: "text/html; charset=utf-8" }],
      body: Buffer.from(body).toString("base64"),
    }).catch(() => undefined);
  });
  return client.send("Fetch.enable", { patterns: [{ urlPattern: "*://*.test*", requestStage: "Request" }] });
}

async function openPage(debugPort, clients, extensionId, url) {
  const page = await attach(await openTarget(debugPort, "about:blank"), clients, ["Page", "Runtime"]);
  await serve(page, extensionId);
  await page.send("Page.navigate", { url });
  await retry(async () => (await evaluate(page, "document.readyState")) === "complete" &&
    (await evaluate(page, "location.origin")) === new URL(url).origin, `${url} did not load`);
  return page;
}

async function sendAll(page, extensionId) {
  return evaluate(page, `(async () => {
    const answers = [];
    for (const message of ${JSON.stringify(ATTACK_MESSAGES)}) {
      answers.push(await new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, message,
        answer => resolve(answer ?? { lastError: chrome.runtime.lastError?.message ?? "none" }))));
    }
    return answers;
  })()`);
}

function assertAllRefused(answers, where) {
  assert.equal(answers.length, ATTACK_MESSAGES.length, `${where}: every message must get an answer`);
  answers.forEach((answer, index) => {
    const type = ATTACK_MESSAGES[index].type;
    assert.equal(answer?.ok, false, `${where}: ${type} must be refused, got ${JSON.stringify(answer)}`);
    assert.deepEqual(Object.keys(answer).sort(), ["error", "ok"], `${where}: ${type} must say nothing but the refusal`);
    assert.equal(answer.error, "APP_ORIGIN_NOT_ALLOWED", `${where}: ${type}`);
  });
}

async function extensionState(worker) {
  return evaluate(worker, `(async () => ({
    session: (await chrome.storage.session.get("unlockedVaultSession")).unlockedVaultSession ?? null,
    settings: (await chrome.storage.local.get("keyVaultSettings")).keyVaultSettings ?? null,
  }))()`);
}

async function unusedPort() {
  const server = createServer();
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  await new Promise(resolve => server.close(resolve));
  return port;
}

async function main() {
  const clients = [];
  let chromium;
  // The proxy needs one allowed port; nothing listens there. 7341 is refused by the proxy itself.
  const proxy = await startLoopbackTestProxy([await unusedPort()]);
  try {
    chromium = await launchChromium({ profilePrefix: "key-vault-spoof-redteam-e2e-", clients, loopbackProxy: proxy.url });
    const { debugPort, extensionId, worker } = chromium;
    await retry(async () => (await evaluate(worker, `typeof chrome?.storage?.local?.set === "function"`)) === true, "extension worker was not ready");
    const settings = { appOrigin: APP_ORIGIN, aiBrokerEnabled: false };
    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify(settings)} })`);
    checkpoint(`Chromium started with the extension; the vault app is ${APP_ORIGIN}`);

    // Strangers and lookalikes, each in its own top-level tab.
    for (const origin of STRANGERS) {
      const page = await openPage(debugPort, clients, extensionId, `${origin}/`);
      assertAllRefused(await sendAll(page, extensionId), origin);
      checkpoint(`${origin}: all ${ATTACK_MESSAGES.length} vault messages refused with APP_ORIGIN_NOT_ALLOWED`);
    }

    // Plain http under the app's host name: the manifest does not even give it chrome.runtime.sendMessage.
    const http = await openPage(debugPort, clients, extensionId, `${PLAIN_HTTP}/`);
    assert.equal(await evaluate(http, `typeof globalThis.chrome?.runtime?.sendMessage`), "undefined");
    checkpoint(`${PLAIN_HTTP}: the page has no way to message the extension`);

    // A stranger iframe inside the real app page.
    const framed = await openPage(debugPort, clients, extensionId, `${APP_ORIGIN}/framed`);
    const frameAnswers = await retry(async () => evaluate(framed, "window.__frameAnswers"), "the stranger frame did not report");
    assertAllRefused(frameAnswers, `${FRAME_ORIGIN} inside ${APP_ORIGIN}`);
    checkpoint(`stranger iframe inside the app page: all ${ATTACK_MESSAGES.length} refused`);

    // Nothing the attackers sent landed: no vault session, settings unchanged.
    const after = await extensionState(worker);
    assert.equal(after.session, null, "a stranger must not be able to plant a vault session");
    assert.deepEqual(after.settings, settings, "a stranger must not change the extension settings");
    checkpoint("no vault session was planted and the settings are unchanged");

    // Control: the real app origin is accepted, so the refusals above came from the origin check.
    const app = await openPage(debugPort, clients, extensionId, `${APP_ORIGIN}/`);
    const answer = (message) => evaluate(app, `new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify(message)}, resolve))`);
    assert.equal((await answer(ATTACK_MESSAGES[0]))?.ok, true, "the app origin can open a session");
    assert.equal((await extensionState(worker)).session?.credentials?.[0]?.id, "redteam-entry");
    assert.equal((await answer({ type: "KV_ROTATION_RECORDS", receiptVersion: 1 }))?.ok, true);
    assert.equal((await answer({ type: "KV_LOCK" }))?.ok, true);
    assert.equal((await extensionState(worker)).session, null, "the app origin can lock again");
    checkpoint("control: the real app origin opens, reads and locks");
    assert.equal(proxy.forwardedCount(7341), 0);
    console.log("spoof-redteam-e2e passed");
  } finally {
    for (const client of clients) client.close();
    if (chromium) await chromium.shutdown().catch(() => undefined);
    await proxy.close();
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
