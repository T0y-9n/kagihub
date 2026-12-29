// A local app asks to pair; the person presses the allow-connection button in the extension popup; the broker
// records the app.
// Real parts only: real Chromium with the unpacked extension, the real broker daemon (broker/dist/daemon.js)
// started the way Mail-Thunder starts it, a real requesting process (this node process, raw loopback HTTP,
// no token), the vault session pushed through the PWA path, and the real popup button.
//
// A pairing once looked as if it never reached the broker; the vault was in fact locked (the popup showed the
// locked notice, the requests ended VAULT_LOCKED). This test guards the unlocked path end to end;
// KV_E2E_PRIOR_PAIRING=1 also covers an app paired before from another executable.
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { attach, brokerDist, evaluate, freePort, launchChromium, makeCheckpoint, openActionPopup, openTarget, retry, stopProcess } from "./harness.mjs";

const TEST_ORIGIN = "https://key-vault-e2e.test";
const checkpoint = makeCheckpoint("app-pairing-approve-e2e");

async function brokerHealthy(port) {
  try { return (await fetch(`http://127.0.0.1:${port}/v1/health`, { signal: AbortSignal.timeout(800) })).status === 200; } catch { return false; }
}

async function main() {
  const brokerPort = await freePort();
  const tokenText = randomBytes(32).toString("base64url");
  const workspace = await mkdtemp(join(tmpdir(), "kv-pairing-approve-e2e-"));
  const pairingPath = join(workspace, "paired-apps.json");
  // As on the user's PC (12-04): the app was paired before from another executable, and asks again.
  if (process.env.KV_E2E_PRIOR_PAIRING === "1") {
    await writeFile(pairingPath, JSON.stringify({ version: 1, apps: [{ appId: "code-rei-adapter-host", displayName: "Code:Rei Adapter Host",
      binaryPath: "C:\\Programs\\Code-Rei\\target\\release\\node.exe", binarySha256: "63c259c8".padEnd(64, "0"), pairedAt: Date.now() - 86_400_000, epoch: 44 }] }));
  }
  const clients = [];
  const cleanupProblems = [];
  let chromium;
  let daemon;
  try {
    chromium = await launchChromium({ profilePrefix: "key-vault-pairing-e2e-", clients, directPorts: [brokerPort] });
    const { debugPort, extensionId, worker } = chromium;
    const extensionOrigin = `chrome-extension://${extensionId}`;
    daemon = spawn(process.execPath, [join(brokerDist, "daemon.js")], {
      env: { ...process.env, KV_BROKER_TOKEN: tokenText, KV_BROKER_PORT: String(brokerPort), KV_BROKER_EXTENSION_ORIGIN: extensionOrigin,
        KV_BROKER_PAIRING_PATH: pairingPath, KV_BROKER_SIGNING_STATE_PATH: join(workspace, "signing") },
      stdio: ["ignore", "ignore", "pipe"], windowsHide: true,
    });
    let daemonStderr = "";
    daemon.stderr.on("data", (chunk) => { daemonStderr += String(chunk).slice(-2000); });
    await retry(() => brokerHealthy(brokerPort), `Broker daemon did not come up: ${daemonStderr}`);
    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({
      appOrigin: TEST_ORIGIN, aiBrokerEnabled: true, brokerUrl: `http://127.0.0.1:${brokerPort}`, integrationToken: tokenText,
    })} })`);
    checkpoint(`Broker on 127.0.0.1:${brokerPort}; extension configured with its token`);

    // --- The app asks to pair: no token, the broker observes which executable owns the connection.
    const asked = await fetch(`http://127.0.0.1:${brokerPort}/v1/apps/pair-request`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ appId: "code-rei-adapter-host", displayName: "Code:Rei Adapter Host", showsCode: true }),
    });
    const askedBody = await asked.json();
    assert.equal(asked.status, 202, JSON.stringify(askedBody));
    const pairingId = askedBody.pairingId;
    checkpoint(`pair-request accepted (${pairingId.slice(0, 6)}…)`);

    // --- Unlocked vault (PWA path).
    const page = await attach(await openTarget(debugPort, "about:blank"), clients, ["Page", "Runtime"]);
    await page.send("Fetch.enable", { patterns: [{ urlPattern: `${TEST_ORIGIN}/*`, requestStage: "Request" }] });
    page.on("Fetch.requestPaused", (event) => {
      void page.send("Fetch.fulfillRequest", { requestId: event.requestId, responseCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "text/html; charset=utf-8" }],
        body: Buffer.from("<!doctype html><html><body>KagiHub PWA stand-in page</body></html>").toString("base64") });
    });
    await page.send("Page.navigate", { url: `${TEST_ORIGIN}/app` });
    await retry(async () => (await evaluate(page, "location.href")) === `${TEST_ORIGIN}/app`, "PWA origin page did not load");
    const synced = await evaluate(page, `new Promise((resolve) => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_SYNC_SESSION",
      credentials: [{ id: "credential-pairing-e2e", title: "E2E", space: "shared", path: "共有 / E2E", username: "pairing-e2e-user", password: "not-a-secret", urls: ["https://unrelated.example.test/login"] }],
      expiresAt: Date.now() + 5 * 60_000,
    })}, resolve))`);
    assert.equal(synced?.ok, true, `PWA session was rejected: ${JSON.stringify(synced)}`);

    // --- The person opens the popup and presses the allow-connection button on the card.
    await evaluate(worker, `chrome.alarms.create("keyVaultBrokerPoll", { when: Date.now(), periodInMinutes: 0.5 })`);
    await retry(async () => (await evaluate(worker, `chrome.action.getBadgeText({})`)) !== "", "the pending pairing never showed on the badge");
    const popup = await attach(await openActionPopup(worker, debugPort, extensionId), clients, ["Page", "Runtime"]);
    const number = await retry(() => evaluate(popup, `document.querySelector("#app-pairings .pairing-code")?.textContent ?? null`), "the popup never showed the number");
    assert.equal(number.replace(" ", ""), askedBody.code, "the popup shows the number the app was given");
    if (process.env.KV_PAIRING_SCREENSHOT) {
      const { data } = await popup.send("Page.captureScreenshot", { format: "png" });
      await writeFile(process.env.KV_PAIRING_SCREENSHOT, Buffer.from(data, "base64"));
    }
    await retry(async () => evaluate(popup, `(() => {
      const button = [...document.querySelectorAll("#app-pairings button.approve")].find((item) => !item.disabled);
      if (!button) return false;
      button.click();
      return true;
    })()`), "the popup never showed the 「接続を許可」 button");
    checkpoint("Pressed 「接続を許可」");
    const warning = await evaluate(popup, `document.querySelector("#app-pairings .approval-warning")?.textContent ?? null`).catch(() => null);

    // --- The broker must record the app, and the app must be able to claim its token.
    // The approval writes a record whose epoch is above any earlier one (44 in the prior-pairing case).
    const recorded = await retry(async () => {
      const text = await readFile(pairingPath, "utf8").catch(() => "");
      const app = text ? JSON.parse(text).apps.find((item) => item.appId === "code-rei-adapter-host") : undefined;
      return app && app.epoch !== 44 ? app : null;
    }, `the broker never recorded the approval (popup warning: ${warning}; daemon: ${daemonStderr})`, 15_000).catch(async (error) => {
      const popupText = await evaluate(popup, `document.querySelector("#app-pairings")?.innerText ?? ""`).catch(() => "(popup gone)");
      throw new Error(`${error.message}\npopup now: ${popupText}`);
    });
    assert.equal(recorded.binaryPath, process.execPath);
    const claimed = await fetch(`http://127.0.0.1:${brokerPort}/v1/apps/pair-request/${pairingId}`);
    const claimedBody = await claimed.json();
    assert.equal(claimed.status, 200, JSON.stringify(claimedBody));
    assert.equal(claimedBody.state, "APPROVED");
    assert.match(claimedBody.token ?? "", /^[A-Za-z0-9_-]{43}$/);
    await retry(async () => (await evaluate(worker, `chrome.action.getBadgeText({})`)) === "", "the badge did not clear after the approval");
    checkpoint("Broker recorded the app, the app claimed its token, the badge cleared");
    process.stdout.write("PASS app pairing: pair-request -> popup approve -> broker ledger -> app claims token -> badge clears\n");
  } finally {
    for (const client of clients) client.close?.();
    if (daemon) await stopProcess(daemon, "broker daemon").catch((error) => cleanupProblems.push(error.message));
    if (chromium) await chromium.shutdown().catch((error) => cleanupProblems.push(error.message));
    await rm(workspace, { recursive: true, force: true }).catch(() => undefined);
  }
  // Reached only on a green run: a daemon or browser that did not exit is a failure, not a silent skip.
  if (cleanupProblems.length > 0) throw new Error(`cleanup problems: ${cleanupProblems.join("; ")}`);
}

await main();
