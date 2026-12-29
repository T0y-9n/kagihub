import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { generateTotpCode } from "../totp.js";
import {
  FatalError, attach, brokerDist, closeTarget, ensureTargetClosed, evaluate, focusBrowserWindow, freePort, launchChromium, makeCheckpoint,
  openActionPopup, openAutoTypeFallbackPopup, openTarget, popupUrl, pressAutoTypeHotkey, pressEnter, retry, targets, typeText, workspaceDirectory,
} from "./harness.mjs";

const TEST_ORIGIN = "https://key-vault-e2e.test";
const TEST_URL = `${TEST_ORIGIN}/login`;
const MACRO_URL = `${TEST_ORIGIN}/nonstandard-login`;
const MULTISTAGE_ORIGIN = "https://staged-e2e.test";
const MULTISTAGE_URL = `${MULTISTAGE_ORIGIN}/login`;
const AMBIGUOUS_ORIGIN = "https://ambiguous-next-e2e.test";
const AMBIGUOUS_URL = `${AMBIGUOUS_ORIGIN}/login`;
// RFC 6238 test seed (public vector; not a real secret).
const TOTP_URI = "otpauth://totp/E2E:staged?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30";
const LAN_ORIGIN = "http://192.168.0.10";
const LAN_URL = `${LAN_ORIGIN}/login`;
const PUBLIC_HTTP_ORIGIN = "http://public-e2e.test";
const PUBLIC_HTTP_URL = `${PUBLIC_HTTP_ORIGIN}/login`;
// Recording mode: a two-document login (ID -> Next -> new document with the password -> Enter -> /home
// without a form).
const RECORD_ORIGIN = "https://record-e2e.test";
const RECORD_URL = `${RECORD_ORIGIN}/login`;
const RECORD_PASSWORD_URL = `${RECORD_ORIGIN}/login/password`;
const RECORD_HOME_URL = `${RECORD_ORIGIN}/home`;
const RECORD_TYPED_ID = "typed-by-hand-id";
const RECORD_TYPED_PASSWORD = "typed-by-hand-pw";
const TEST_USERNAME = "e2e-owner@example.test";
const TEST_PASSWORD = "e2e-password-not-a-real-secret";

const checkpoint = makeCheckpoint("e2e");

async function main() {
  const brokerPort = await freePort();
  const tokenText = randomBytes(32).toString("base64url");
  let chromium;
  let bridge;
  let mcpClient;
  let mcpServer;
  const clients = [];
  const cleanupProblems = [];
  try {
    // Headless: an action popup closes as soon as its window loses OS focus. On a desktop where other programs
    // open windows (2026-12-01: 7 of 7 visible runs lost a popup mid-step), a visible test window cannot keep it.
    chromium = await launchChromium({ profilePrefix: "key-vault-extension-e2e-", clients, headless: true });
    const { debugPort, extensionId, worker, executable } = chromium;
    checkpoint("Chromium started with an isolated profile; unpacked extension enabled; service worker running");

    const { decodeBrokerToken } = await import(pathToFileURL(join(brokerDist, "config.js")));
    const { createHttpBridge, listenHttpBridge } = await import(pathToFileURL(join(brokerDist, "http-bridge.js")));
    const { createMcpServer } = await import(pathToFileURL(join(brokerDist, "mcp-server.js")));
    const { BrokerStore } = await import(pathToFileURL(join(brokerDist, "store.js")));
    const { Client } = await import(pathToFileURL(join(workspaceDirectory, "broker", "node_modules", "@modelcontextprotocol", "sdk", "dist", "esm", "client", "index.js")));
    const { InMemoryTransport } = await import(pathToFileURL(join(workspaceDirectory, "broker", "node_modules", "@modelcontextprotocol", "sdk", "dist", "esm", "inMemory.js")));
    const { authenticatedBrokerCall } = await import(pathToFileURL(join(brokerDist, "challenge-client.js")));
    const store = new BrokerStore();
    const brokerConfig = {
      port: brokerPort,
      token: decodeBrokerToken(tokenText),
      extensionOrigin: `chrome-extension://${extensionId}`,
    };
    bridge = createHttpBridge(brokerConfig, store);
    await listenHttpBridge(bridge, brokerPort);
    const issuance = await authenticatedBrokerCall(brokerConfig, "/v1/auth/extension-token", "GET");
    if (issuance.status !== 200) throw new Error("Could not obtain the extension credential");
    const { token: integrationToken } = JSON.parse(issuance.bodyText);
    mcpServer = createMcpServer(store);
    mcpClient = new Client({ name: "key-vault-extension-e2e", version: "1.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await mcpServer.connect(serverTransport);
    await mcpClient.connect(clientTransport);
    checkpoint("Loopback broker is listening (POST exact-Origin; GET authenticated without mandatory Origin)");

    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({
      appOrigin: TEST_ORIGIN,
      aiBrokerEnabled: true,
      brokerUrl: `http://127.0.0.1:${brokerPort}`,
      integrationToken,
    })} })`);
    checkpoint("Extension settings were stored locally");

    const pageTarget = await openTarget(debugPort, "about:blank");
    const page = await attach(pageTarget, clients, ["Page", "Runtime"]);
    await page.send("Fetch.enable", { patterns: [TEST_ORIGIN, MULTISTAGE_ORIGIN, AMBIGUOUS_ORIGIN, LAN_ORIGIN, PUBLIC_HTTP_ORIGIN, RECORD_ORIGIN].map((origin) => ({ urlPattern: `${origin}/*`, requestStage: "Request" })) });
    const html = `<!doctype html><html><body><form id="login"><input id="username" autocomplete="username"><input id="password" type="password"><button type="submit">送信</button></form><script>window.__submitCount=0;document.querySelector('form').addEventListener('submit',event=>{event.preventDefault();window.__submitCount+=1})</script></body></html>`;
    const macroHtml = `<!doctype html><html><body><form id="macro-login"><input id="account"><input id="password" type="password"><input id="confirmation" type="password"><button type="submit">送信</button></form><script>window.__submitCount=0;document.querySelector('form').addEventListener('submit',event=>{event.preventDefault();window.__submitCount+=1})</script></body></html>`;
    // Staged SPA login: account -> (Next) -> password -> (Next) -> one-time code -> (Enter). One <form>,
    // fields revealed per stage.
    const multiStageHtml = `<!doctype html><html><body><form id="staged"><input id="account" autocomplete="username"><input id="password" type="password" style="display:none"><input id="otp" autocomplete="one-time-code" inputmode="numeric" style="display:none"><button>次へ</button></form><script>window.__submitCount=0;window.__stage=0;document.querySelector('form').addEventListener('submit',event=>{event.preventDefault();window.__submitCount+=1;window.__stage+=1;if(window.__stage===1)document.querySelector('#password').style.display='';if(window.__stage===2)document.querySelector('#otp').style.display=''})</script></body></html>`;
    // {NEXT} must refuse to guess between two explicit submit controls (and never click a type-less Cancel outside the form).
    const ambiguousHtml = `<!doctype html><html><body><form id="two-submits"><input id="account" autocomplete="username"><button type="submit" id="go">次へ</button><button type="submit" id="other">別の送信</button></form><button id="cancel">キャンセル</button><script>window.__submitCount=0;window.__cancelCount=0;document.querySelector('form').addEventListener('submit',event=>{event.preventDefault();window.__submitCount+=1});document.querySelector('#cancel').addEventListener('click',()=>{window.__cancelCount+=1})</script></body></html>`;
    const recordStep1Html = `<!doctype html><html><body><form id="step1"><input id="account" autocomplete="username"><button type="submit">次へ</button></form><script>document.querySelector('form').addEventListener('submit',event=>{event.preventDefault();location.href='/login/password'})</script></body></html>`;
    const recordStep2Html = `<!doctype html><html><body><form id="step2"><input id="password" type="password"><button type="submit">ログイン</button></form><script>document.querySelector('form').addEventListener('submit',event=>{event.preventDefault();location.href='/home'})</script></body></html>`;
    const recordHomeHtml = `<!doctype html><html><body><h1 id="home">ログイン済み</h1></body></html>`;
    const recordFixture = (url) => url.startsWith(RECORD_PASSWORD_URL) ? recordStep2Html : url.startsWith(RECORD_HOME_URL) ? recordHomeHtml : recordStep1Html;
    // A slow server: while set, the password document answers late, so the old document is still showing
    // when the confirmed {NEXT} returns and the extension starts waiting for the next stage.
    let slowRecordPasswordMs = 0;
    page.on("Fetch.requestPaused", async (event) => {
      if (slowRecordPasswordMs > 0 && event.request.url.startsWith(RECORD_PASSWORD_URL)) await new Promise((resolve) => setTimeout(resolve, slowRecordPasswordMs));
      void page.send("Fetch.fulfillRequest", {
        requestId: event.requestId,
        responseCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "text/html; charset=utf-8" }],
        body: Buffer.from(event.request.url.startsWith(RECORD_ORIGIN) ? recordFixture(event.request.url) : event.request.url.startsWith(MULTISTAGE_URL) ? multiStageHtml : event.request.url.startsWith(AMBIGUOUS_URL) ? ambiguousHtml : event.request.url.startsWith(MACRO_URL) ? macroHtml : html).toString("base64"),
      });
    });
    await page.send("Page.navigate", { url: TEST_URL });
    await retry(async () => (await evaluate(page, "location.href")) === TEST_URL, "Test HTTPS page did not load");
    checkpoint("Intercepted HTTPS login page is active");

    const sessionResult = await evaluate(page, `new Promise((resolve) => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_SYNC_SESSION",
      credentials: [{
        id: "credential-e2e",
        title: "E2E n8n",
        space: "shared",
        path: "共有 / E2E / n8n",
        username: TEST_USERNAME,
        password: TEST_PASSWORD,
        urls: [TEST_URL],
        autoTypeRules: [{
          id: "macro-e2e", urlRuleId: "macro-url-e2e", sequence: "{USERNAME}{TAB}{WAIT:50}{PASSWORD}", enabled: true,
          scopeUrl: MACRO_URL, scopeMode: "exact",
        }],
      }, {
        id: "credential-multistage-e2e", title: "E2E Staged", space: "shared", path: "共有 / E2E / Staged",
        username: TEST_USERNAME, password: TEST_PASSWORD, urls: [MULTISTAGE_URL], totp: TOTP_URI, idpOrigins: [],
        autoTypeRules: [{
          id: "macro-staged", urlRuleId: "staged-url", sequence: "{USERNAME}{NEXT}{PASSWORD}{NEXT}{TOTP}{ENTER}", enabled: true,
          scopeUrl: MULTISTAGE_URL, scopeMode: "exact",
        }],
      }, {
        id: "credential-ambiguous-e2e", title: "E2E Ambiguous Next", space: "shared", path: "共有 / E2E / Ambiguous",
        username: TEST_USERNAME, password: TEST_PASSWORD, urls: [AMBIGUOUS_URL], idpOrigins: [],
        autoTypeRules: [{
          id: "macro-ambiguous", urlRuleId: "ambiguous-url", sequence: "{USERNAME}{NEXT}{PASSWORD}{ENTER}", enabled: true,
          scopeUrl: AMBIGUOUS_URL, scopeMode: "exact",
        }],
      }, {
        id: "credential-record-e2e", title: "E2E Record", space: "shared", path: "共有 / E2E / Record",
        username: TEST_USERNAME, password: TEST_PASSWORD, urls: [RECORD_URL], idpOrigins: [], autoTypeRules: [],
      }, {
        id: "credential-lan-e2e", title: "LAN Router", space: "shared", path: "共有 / 機器 / Router",
        username: TEST_USERNAME, password: TEST_PASSWORD, urls: [LAN_URL],
      }, {
        id: "credential-public-http-e2e", title: "Public HTTP", space: "shared", path: "共有 / 拒否テスト",
        username: TEST_USERNAME, password: TEST_PASSWORD, urls: [PUBLIC_HTTP_URL],
      }],
      expiresAt: Date.now() + 5 * 60_000,
    })}, resolve))`);
    assert.equal(sessionResult?.ok, true, `PWA session was rejected: ${JSON.stringify(sessionResult)}`);
    checkpoint("PWA session reached chrome.storage.session");

    const registeredCommands = await evaluate(worker, "chrome.commands.getAll()");
    checkpoint(`Registered commands: ${JSON.stringify(registeredCommands)}`);
    const autoTypeCommand = registeredCommands?.find((command) => command.name === "autotype");
    assert.equal(autoTypeCommand?.shortcut, "Alt+Shift+K");
    await pressAutoTypeHotkey(page, worker);
    const autoTyped = await retry(async () => {
      const state = await evaluate(page, `({username:document.querySelector("#username").value,password:document.querySelector("#password").value,submitCount:window.__submitCount})`);
      return state.username === TEST_USERNAME && state.password === TEST_PASSWORD ? state : null;
    }, "Alt+Shift+K Auto-Type did not fill the standard login form");
    assert.deepEqual(autoTyped, { username: TEST_USERNAME, password: TEST_PASSWORD, submitCount: 0 });
    checkpoint("Alt+Shift+K Auto-Type filled one exact HTTPS candidate without submitting");
    await page.send("Page.reload");
    await retry(async () => (await evaluate(page, `document.querySelector("#username")?.value`)) === "", "HTTPS fixture did not reset after Auto-Type");

    await page.send("Page.navigate", { url: MACRO_URL });
    await retry(async () => (await evaluate(page, "location.href")) === MACRO_URL, "Macro fixture did not load");
    await evaluate(page, `document.querySelector("#account").focus()`);
    await pressAutoTypeHotkey(page, worker);
    const macroTyped = await retry(async () => {
      const state = await evaluate(page, `({account:document.querySelector("#account").value,password:document.querySelector("#password").value,confirmation:document.querySelector("#confirmation").value,submitCount:window.__submitCount})`);
      return state.account === TEST_USERNAME && state.password === TEST_PASSWORD ? state : null;
    }, "Saved declarative Auto-Type macro did not execute");
    assert.deepEqual(macroTyped, { account: TEST_USERNAME, password: TEST_PASSWORD, confirmation: "", submitCount: 0 });
    checkpoint("Saved USERNAME/TAB/WAIT/PASSWORD macro ran after standard detection failed, without submitting");

    await page.send("Page.navigate", { url: TEST_URL });
    await retry(async () => (await evaluate(page, "location.href")) === TEST_URL, "HTTPS fixture did not restore after macro Auto-Type");


    const firstPopupTarget = await openActionPopup(worker, debugPort, extensionId);
    checkpoint("Action popup opened with activeTab authority");
    const candidate = await retry(async () => {
      const result = await mcpClient.callTool({ name: "credentials.candidates_for_active_tab", arguments: {} });
      return result.isError ? null : result.structuredContent?.candidates?.[0];
    }, "The extension did not register an active-tab broker session").catch(async (error) => {
      const workerState = await evaluate(worker, `chrome.storage.session.get("unlockedVaultSession").then(({ unlockedVaultSession: session }) => ({ session: Boolean(session), brokerSession: Boolean(session?.brokerSessionId), activeTab: session?.brokerActiveTab ? { origin: session.brokerActiveTab.origin ?? null } : null }))`).catch(() => ({ workerClosed: true }));
      const popups = (await targets(debugPort)).filter((item) => item.url === popupUrl(extensionId)).map((item) => item.id);
      throw new Error(`${error.message}; popupStillOpen=${popups.includes(firstPopupTarget.id)}; worker=${JSON.stringify(workerState)}`);
    });
    const requested = await mcpClient.callTool({ name: "credentials.request_fill", arguments: { handle: candidate.handle } });
    assert.equal(requested.isError, undefined);
    const requestStatus = requested.structuredContent;
    checkpoint("Anonymous AI request entered local approval state");
    const popup = await attach(firstPopupTarget, clients, ["Page", "Runtime"]);
    await popup.send("Page.reload");
    const approval = await retry(async () => evaluate(popup, `(() => {
      const button = document.querySelector(".approve");
      if (!button) return null;
      return {
        text: button.textContent,
        details: document.querySelector(".ai-request")?.textContent,
      };
    })()`), "The local approval UI did not show the broker request").catch(async (error) => {
      const popupState = await evaluate(popup, `({
        readyState: document.readyState,
        status: document.querySelector("#status")?.textContent,
        approvalHidden: document.querySelector("#ai-approval")?.hidden,
        cards: document.querySelectorAll(".ai-request").length,
      })`).catch(() => ({ targetClosed: true }));
      const sessionState = await evaluate(worker, `chrome.storage.session.get(["aiBrokerPending", "unlockedVaultSession"]).then((value) => ({
        pendingCount: Array.isArray(value.aiBrokerPending) ? value.aiBrokerPending.length : -1,
        brokerSession: Boolean(value.unlockedVaultSession?.brokerSessionId),
      }))`).catch(() => ({ workerClosed: true }));
      throw new Error(`${error.message}; popup=${JSON.stringify(popupState)}; session=${JSON.stringify(sessionState)}`);
    });
    assert.equal(approval.text, "1回だけ入力");
    assert.match(approval.details, /共有 \/ E2E \/ n8n/);
    assert.doesNotMatch(JSON.stringify(candidate), /credential-e2e|E2E n8n|e2e-owner|e2e-password/);
    checkpoint("Local popup rendered full path without broker disclosure");
    await evaluate(popup, `document.querySelector(".approve").click()`);

    const filled = await retry(async () => {
      const state = await evaluate(page, `({
        username: document.querySelector("#username").value,
        password: document.querySelector("#password").value,
        submitCount: window.__submitCount,
      })`);
      return state.username === TEST_USERNAME && state.password === TEST_PASSWORD ? state : null;
    }, "The approved credential was not filled");
    assert.deepEqual(filled, { username: TEST_USERNAME, password: TEST_PASSWORD, submitCount: 0 });
    const completed = await mcpClient.callTool({ name: "credentials.request_status", arguments: { requestHandle: requestStatus.requestHandle } });
    assert.equal(completed.structuredContent?.status, "FILLED");
    await ensureTargetClosed(debugPort, firstPopupTarget.id);
    checkpoint("HTTPS AI approval filled without submitting");

    // When a popup step fails, say whether the popup we attached to is still there and what else could have opened one.
    const popupFailure = (target) => async (error) => {
      const popups = (await targets(debugPort)).filter((item) => item.url === popupUrl(extensionId)).map((item) => item.id);
      const workerState = await evaluate(worker, `chrome.storage.session.get(null).then((all) => ({ notice: all.autoTypeNotice?.reason ?? null, captureQueue: (all.passwordCaptureQueue ?? []).length, captureSession: Object.keys(all.passwordCaptureSession ?? {}).length }))`).catch(() => ({ workerClosed: true }));
      throw new Error(`${error.message}; attachedStillOpen=${popups.includes(target.id)}; openPopups=${popups.length}; worker=${JSON.stringify(workerState)}`);
    };
    await page.send("Page.navigate", { url: LAN_URL });
    await retry(async () => (await evaluate(page, "location.href")) === LAN_URL, "Test LAN HTTP page did not load");
    const manualLanPopupTarget = await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker);
    const manualLanPopup = await attach(manualLanPopupTarget, clients);
    await retry(async () => evaluate(manualLanPopup, `Boolean(document.querySelector(".candidate"))`), "LAN manual candidate was not rendered").catch(popupFailure(manualLanPopupTarget));
    await evaluate(manualLanPopup, `document.querySelector(".candidate").click()`);
    const lanWarning = await retry(async () => evaluate(manualLanPopup, `document.querySelector(".manual-lan-confirmation")?.textContent`), "LAN manual warning was not rendered").catch(popupFailure(manualLanPopupTarget));
    assert.match(lanWarning, /192\.168\.100\.253/);
    await evaluate(manualLanPopup, `document.querySelector(".manual-lan-confirmation .approve").click()`);
    const manualLanFilled = await retry(async () => {
      const state = await evaluate(page, `({username:document.querySelector("#username").value,password:document.querySelector("#password").value,submitCount:window.__submitCount})`);
      return state.username === TEST_USERNAME && state.password === TEST_PASSWORD ? state : null;
    }, "Explicitly confirmed LAN manual fill failed").catch(async (error) => {
      const pageState = await evaluate(page, `({url:location.href,username:document.querySelector("#username")?.value,passwordLength:document.querySelector("#password")?.value.length,visibility:document.visibilityState})`).catch(() => ({ closed: true }));
      const popupState = await evaluate(manualLanPopup, `({status:document.querySelector("#status")?.textContent,body:document.body.textContent})`).catch(() => ({ closed: true }));
      throw new Error(`${error.message}; page=${JSON.stringify(pageState)}; popup=${JSON.stringify(popupState)}`);
    });
    assert.equal(manualLanFilled.submitCount, 0);
    await ensureTargetClosed(debugPort, manualLanPopupTarget.id);
    checkpoint("LAN HTTP manual fill required an extra exact-origin confirmation");

    await page.send("Page.reload");
    await retry(async () => (await evaluate(page, "location.href")) === LAN_URL && (await evaluate(page, `document.querySelector("#username")?.value`)) === "", "LAN fixture did not reset");
    const aiLanPopupTarget = await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker);
    const aiLanPopup = await attach(aiLanPopupTarget, clients, ["Page", "Runtime"]);
    await retry(async () => evaluate(aiLanPopup, `document.readyState === "complete" && Boolean(document.querySelector(".candidate"))`), "LAN popup did not finish rebinding the active document").catch(popupFailure(aiLanPopupTarget));
    const lanCandidate = await retry(async () => {
      // Binding the broker to the active tab needs a focused window (tabs.query({ currentWindow })); the off-screen
      // test window can drop focus, so each attempt re-focuses it and asks the popup to re-bind, as a human's open popup would.
      await focusBrowserWindow(worker);
      await evaluate(aiLanPopup, `chrome.tabs.query({active:true,currentWindow:true}).then(([active])=>chrome.runtime.sendMessage({type:"KV_AI_PENDING",tabId:active.id}))`).catch(() => undefined);
      const result = await mcpClient.callTool({ name: "credentials.candidates_for_active_tab", arguments: {} });
      return result.structuredContent?.candidates?.find((item) => item.siteOrigin === LAN_ORIGIN) ?? null;
    }, "LAN origin was not anonymously registered with the broker");
    const lanRequested = await mcpClient.callTool({ name: "credentials.request_fill", arguments: { handle: lanCandidate.handle } });
    await retry(async () => evaluate(aiLanPopup, `chrome.tabs.query({active:true,currentWindow:true}).then(([active])=>chrome.runtime.sendMessage({type:"KV_AI_PENDING",tabId:active.id})).then((response)=>response.pending.length)`), "LAN AI request did not reach extension storage");
    await aiLanPopup.send("Page.reload");
    const aiLanWarning = await retry(async () => evaluate(aiLanPopup, `(() => {const warning=document.querySelector(".lan-http-warning");const button=document.querySelector(".ai-request .approve");return warning&&button?{text:warning.textContent,disabled:button.disabled}:null})()`), "LAN AI warning was not rendered").catch(async (error) => {
      const popupState = await evaluate(aiLanPopup, `({status:document.querySelector("#status")?.textContent,cards:document.querySelectorAll(".ai-request").length,body:document.body.textContent})`).catch(() => ({ closed: true }));
      const workerState = await evaluate(worker, `chrome.storage.session.get(["aiBrokerPending","unlockedVaultSession"]).then((value)=>({pending:value.aiBrokerPending,brokerActiveTab:value.unlockedVaultSession?.brokerActiveTab}))`).catch(() => ({ closed: true }));
      throw new Error(`${error.message}; popup=${JSON.stringify(popupState)}; worker=${JSON.stringify(workerState)}`);
    });
    assert.match(aiLanWarning.text, /192\.168\.100\.253/); assert.equal(aiLanWarning.disabled, true);
    await evaluate(aiLanPopup, `document.querySelector(".lan-http-warning input").click();document.querySelector(".approve").click()`);
    await retry(async () => (await evaluate(page, `document.querySelector("#password").value`)) === TEST_PASSWORD, "Explicitly confirmed LAN AI fill failed");
    const lanCompleted = await mcpClient.callTool({ name: "credentials.request_status", arguments: { requestHandle: lanRequested.structuredContent.requestHandle } });
    assert.equal(lanCompleted.structuredContent?.status, "FILLED");
    assert.equal(await evaluate(page, "window.__submitCount"), 0);
    await ensureTargetClosed(debugPort, aiLanPopupTarget.id);
    checkpoint("LAN HTTP AI fill required checkbox confirmation and did not submit");

    await page.send("Page.navigate", { url: MACRO_URL });
    await retry(async () => (await evaluate(page, "location.href")) === MACRO_URL, "Macro ambiguity fixture did not load");
    await evaluate(page, `document.querySelector("#account").focus()`);
    await evaluate(worker, `chrome.storage.session.get("unlockedVaultSession").then(({unlockedVaultSession:session})=>{const credential=session.credentials.find(item=>item.id==="credential-e2e");credential.autoTypeRules.push({...credential.autoTypeRules[0],id:"macro-e2e-overlap",urlRuleId:"macro-url-e2e-overlap"});return chrome.storage.session.set({unlockedVaultSession:session})})`);
    const ambiguousPopupTarget = await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker);
    // The popup's status line is rendered only after the worker answered every startup message (including the
    // active-tab broker binding), so waiting for it replaces a blind sleep and keeps later steps deterministic.
    const ambiguousPopup = await attach(ambiguousPopupTarget, clients);
    const ambiguousStatus = await retry(async () => {
      const text = await evaluate(ambiguousPopup, `document.querySelector("#status")?.textContent`);
      return text && !text.startsWith("候補を確認しています") ? text : null;
    }, "Overlapping-macro popup did not finish rendering its status");
    assert.match(ambiguousStatus, /複数の保存済み入力ルールが一致したため停止しました/);
    assert.deepEqual(await evaluate(page, `({account:document.querySelector("#account").value,password:document.querySelector("#password").value,submitCount:window.__submitCount})`), { account: "", password: "", submitCount: 0 });
    await closeTarget(debugPort, ambiguousPopupTarget.id);
    await evaluate(worker, `chrome.storage.session.get("unlockedVaultSession").then(({unlockedVaultSession:session})=>{const credential=session.credentials.find(item=>item.id==="credential-e2e");credential.autoTypeRules=credential.autoTypeRules.filter(rule=>rule.id!=="macro-e2e-overlap");return chrome.storage.session.set({unlockedVaultSession:session})})`);
    checkpoint("Overlapping saved macros failed closed before entering either credential field");

    await page.send("Page.navigate", { url: PUBLIC_HTTP_URL });
    await retry(async () => (await evaluate(page, "location.href")) === PUBLIC_HTTP_URL, "Public HTTP fixture did not load");
    const publicPopupTarget = await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker);
    const publicPopup = await attach(publicPopupTarget, clients);
    const publicStatus = await retry(async () => { const text = await evaluate(publicPopup, `document.querySelector("#status")?.textContent`); return text && !text.startsWith("候補を確認しています") ? text : null; }, "Public HTTP refusal was not rendered");
    assert.match(publicStatus, /公開HTTPページには入力しません/);
    assert.equal(await evaluate(publicPopup, `document.querySelectorAll(".candidate").length`), 0);
    // The worker revokes the broker session while the popup renders; the broker must converge to zero candidates.
    await retry(async () => {
      const publicCandidates = await mcpClient.callTool({ name: "credentials.candidates_for_active_tab", arguments: {} });
      return (publicCandidates.structuredContent?.candidates?.length ?? 0) === 0;
    }, "Broker still offered candidates after the public HTTP page was opened").catch(async (error) => {
      const workerState = await evaluate(worker, `(async () => {
        const { unlockedVaultSession: session } = await chrome.storage.session.get("unlockedVaultSession");
        const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
        let capture = null;
        try { const results = await chrome.scripting.executeScript({ target: { tabId: active.id, frameIds: [0] }, func: () => location.href }); capture = results[0]?.result ?? null; }
        catch (captureError) { capture = "ERR " + String(captureError?.message ?? captureError); }
        return { brokerActiveTab: session?.brokerActiveTab ?? null, hasBrokerSession: Boolean(session?.brokerSessionId), active: active ? { id: active.id, url: active.url, windowId: active.windowId } : null, capture };
      })()`).catch((stateError) => ({ workerUnavailable: String(stateError?.message ?? stateError) }));
      const popupState = await evaluate(publicPopup, `({ status: document.querySelector("#status")?.textContent, body: document.body.textContent })`).catch(() => ({ closed: true }));
      throw new Error(`${error.message}; worker=${JSON.stringify(workerState)}; popup=${JSON.stringify(popupState)}`);
    });
    checkpoint("Public HTTP was rejected and the previous broker session was revoked");
    // ---- Multi-stage login: ID -> Next -> password -> Next -> one-time code -> Enter ----
    // Every submit ({NEXT}/{ENTER}) must be confirmed by a human click in the extension popup.
    const confirmAutoTypeStage = async (expectedStage, expectedMode, pathPattern = /共有 \/ E2E \/ Staged/) => {
      const pending = await retry(async () => {
        const value = await evaluate(worker, `chrome.storage.session.get("autoTypeSubmitPending").then((result) => result.autoTypeSubmitPending ?? null)`);
        return value && value.stageNumber === expectedStage ? value : null;
      }, `submit confirmation for stage ${expectedStage} was not published`);
      assert.equal(pending.mode, expectedMode);
      assert.match(pending.path, pathPattern);
      // Close any stale popup (e.g. the public-HTTP refusal popup) so we read one freshly bound to this pending.
      for (const stale of (await targets(debugPort)).filter((item) => item.url === popupUrl(extensionId))) await closeTarget(debugPort, stale.id).catch(() => undefined);
      const target = await retry(async () => {
        // chrome.action.openPopup needs a focused normal window; refocus the login tab first. The off-screen test window
        // can lose OS focus after a popup closes, which makes tabs.query({ lastFocusedWindow: true }) empty, so the
        // window is focused explicitly (a human clicking the popup always has the window focused).
        await page.send("Page.bringToFront").catch(() => undefined);
        await focusBrowserWindow(worker);
        await evaluate(worker, "chrome.action.openPopup()").catch(() => undefined);
        return (await targets(debugPort)).find((item) => item.url === popupUrl(extensionId)) ?? null;
      }, `stage ${expectedStage} confirmation popup did not open`);
      const confirmPopup = await attach(target, clients);
      const heading = await retry(async () => evaluate(confirmPopup, `document.querySelector(".submit-confirmation .approve") ? document.querySelector(".submit-confirmation h2").textContent : null`), `stage ${expectedStage} confirmation card did not render`);
      assert.match(heading, new RegExp(`${expectedStage}段目`));
      assert.doesNotMatch(JSON.stringify(pending), /GEZDGNBVGY3TQOJQ|e2e-password/);
      // The click below is a human's click on the popup in a focused window; re-assert the focus the off-screen window may have dropped.
      await focusBrowserWindow(worker);
      await evaluate(confirmPopup, `document.querySelector(".submit-confirmation .approve").click()`);
      return { target, confirmPopup, pathPattern };
    };
    const closeConfirmPopup = async ({ target, confirmPopup }) => {
      await ensureTargetClosed(debugPort, target.id).catch(() => undefined);
      confirmPopup.close();
    };

    await page.send("Page.navigate", { url: MULTISTAGE_URL });
    await retry(async () => (await evaluate(page, "location.href")) === MULTISTAGE_URL, "Staged login fixture did not load");
    await evaluate(page, `document.querySelector("#account").focus()`);
    await pressAutoTypeHotkey(page, worker);
    await retry(async () => (await evaluate(page, `document.querySelector("#account").value`)) === TEST_USERNAME, "Stage 1 did not fill the account field before requesting confirmation").catch(async (error) => {
      const workerState = await evaluate(worker, `chrome.storage.session.get(["autoTypeNotice", "autoTypeExecutions", "autoTypeSubmitPending"]).then((value) => ({ notice: value.autoTypeNotice ?? null, executions: Object.values(value.autoTypeExecutions ?? {}).map((item) => ({ phase: item.phase, abortReason: item.abortReason ?? null })), pending: value.autoTypeSubmitPending ? 1 : 0 }))`).catch(() => ({ workerClosed: true }));
      const pageState = await evaluate(page, `({ url: location.href, visibility: document.visibilityState, active: document.activeElement?.id ?? null, account: document.querySelector("#account")?.value })`).catch(() => ({ closed: true }));
      const popups = (await targets(debugPort)).filter((item) => item.url === popupUrl(extensionId)).length;
      throw new Error(`${error.message}; worker=${JSON.stringify(workerState)}; page=${JSON.stringify(pageState)}; openPopups=${popups}`);
    });
    assert.equal(await evaluate(page, "window.__submitCount"), 0, "Stage 1 must not submit before confirmation");
    await closeConfirmPopup(await confirmAutoTypeStage(1, "next"));
    await retry(async () => (await evaluate(page, `document.querySelector("#password").value`)) === TEST_PASSWORD, "Stage 2 did not fill the password field after the first confirmation");
    await closeConfirmPopup(await confirmAutoTypeStage(2, "next"));
    const staged = await retry(async () => {
      const otp = await evaluate(page, `document.querySelector("#otp").value`);
      return /^[0-9]{6}$/u.test(otp) ? otp : null;
    }, "Stage 3 did not fill a 6-digit one-time code after the second confirmation");
    // The extension generated the code from the seed; the harness recomputes it (allowing a one-period boundary).
    const expectedNow = (await generateTotpCode(TOTP_URI)).code;
    const expectedPrev = (await generateTotpCode(TOTP_URI, Date.now() - 30_000)).code;
    assert.ok(staged === expectedNow || staged === expectedPrev, `Filled one-time code ${staged} does not match the RFC 6238 generator (${expectedNow}/${expectedPrev})`);
    await closeConfirmPopup(await confirmAutoTypeStage(3, "enter"));
    await retry(async () => (await evaluate(page, "window.__submitCount")) === 3, "All three confirmed stages did not each submit exactly once");
    // Confirming the TOTP stage regenerates the code right before the submit when the 30 s period rolled over while the
    // popup waited (background.js, lastInsertStepIfTotp), so the submitted code is the staged one or a currently valid one.
    const submitted = await evaluate(page, `({account:document.querySelector("#account").value,password:document.querySelector("#password").value,otp:document.querySelector("#otp").value})`);
    assert.deepEqual({ account: submitted.account, password: submitted.password }, { account: TEST_USERNAME, password: TEST_PASSWORD });
    const validAtSubmit = [(await generateTotpCode(TOTP_URI)).code, (await generateTotpCode(TOTP_URI, Date.now() - 30_000)).code];
    assert.ok(submitted.otp === staged || validAtSubmit.includes(submitted.otp), "The submitted one-time code is neither the staged one nor a currently valid one");
    await retry(async () => (await evaluate(worker, `chrome.storage.session.get("autoTypeSubmitPending").then((result) => result.autoTypeSubmitPending ? 1 : 0)`)) === 0, "Completed execution left a dangling submit confirmation");
    checkpoint("Multi-stage login (ID -> 次へ -> password -> 次へ -> TOTP -> Enter) filled each stage and confirmed every submit");


    // ---- {NEXT} with two explicit submit buttons and a type-less Cancel outside the form: refuse, keep the popup open, show why ----
    await page.send("Page.navigate", { url: AMBIGUOUS_URL });
    await retry(async () => (await evaluate(page, "location.href")) === AMBIGUOUS_URL, "Ambiguous {NEXT} fixture did not load");
    await evaluate(page, `document.querySelector("#account").focus()`);
    await pressAutoTypeHotkey(page, worker);
    await retry(async () => (await evaluate(page, `document.querySelector("#account").value`)) === TEST_USERNAME, "Ambiguous fixture stage 1 did not fill the account field");
    const ambiguousConfirm = await confirmAutoTypeStage(1, "next", /共有 \/ E2E \/ Ambiguous/);
    const ambiguousWarning = await retry(async () => {
      const text = await evaluate(ambiguousConfirm.confirmPopup, `document.querySelector(".submit-confirmation .approval-warning")?.textContent ?? null`);
      if (text === null && !(await evaluate(ambiguousConfirm.confirmPopup, `Boolean(document.querySelector(".submit-confirmation"))`))) throw new FatalError("the confirmation card vanished (popup closed before the worker answered)");
      return text;
    }, "Refused {NEXT} did not surface its reason in the still-open popup");
    assert.match(ambiguousWarning, /送信ボタンが複数あるため押しませんでした/);
    assert.deepEqual(await evaluate(page, `({submitCount:window.__submitCount,cancelCount:window.__cancelCount})`), { submitCount: 0, cancelCount: 0 });
    await retry(async () => (await evaluate(worker, `chrome.storage.session.get("autoTypeSubmitPending").then((result) => result.autoTypeSubmitPending ? 1 : 0)`)) === 0, "Refused execution left a dangling submit confirmation");
    await closeConfirmPopup(ambiguousConfirm);
    checkpoint("{NEXT} refused two submit buttons (SUBMIT_TARGET_AMBIGUOUS), never touched the Cancel button, and the popup stayed open with the reason");

    // ---- Recording mode: suggestion badge -> "record these steps" -> hand-typed two-document login
    // -> DSL proposal -> save -> hotkey replays it ----
    const recordingState = () => evaluate(worker, `chrome.storage.session.get("autoTypeRecording").then((result) => result.autoTypeRecording ?? null)`);
    await page.send("Page.navigate", { url: RECORD_URL });
    await retry(async () => (await evaluate(page, "location.href")) === RECORD_URL, "Recording fixture did not load");
    // (1) A matching entry without a rule: the hotkey cannot fill (no password field yet) and opens the popup with activeTab;
    // the popup installs the one-shot observer and the first human key press suggests recording.
    const observePopupTarget = await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker);
    const observePopup = await attach(observePopupTarget, clients);
    await retry(async () => evaluate(observePopup, `Boolean(document.querySelector("#record-start")) && document.querySelectorAll(".candidate").length === 1`), "Popup did not render the record button next to the rule-less candidate").catch(async (error) => {
      const popupState = await evaluate(observePopup, `({ status: document.querySelector("#status")?.textContent, candidates: document.querySelectorAll(".candidate").length, recordHidden: document.querySelector("#macro-record")?.hidden, body: document.querySelector("#macro-record-body")?.textContent })`).catch(() => ({ closed: true }));
      const status = await evaluate(observePopup, `chrome.tabs.query({ active: true, currentWindow: true }).then(([active]) => chrome.runtime.sendMessage({ type: "KV_RECORD_STATUS", tabId: active?.id }).then((r) => ({ tabUrl: active?.url, r })))`).catch((e) => String(e?.message ?? e));
      throw new Error(`${error.message}; popup=${JSON.stringify(popupState)}; status=${JSON.stringify(status)}`);
    });
    const observing = await evaluate(observePopup, `chrome.tabs.query({ active: true, currentWindow: true }).then(([active]) => chrome.runtime.sendMessage({ type: "KV_RECORD_OBSERVE", tabId: active.id }))`);
    assert.equal(observing?.observing, true, `The worker did not install the recording observer: ${JSON.stringify(observing)}`);
    await ensureTargetClosed(debugPort, observePopupTarget.id);
    await page.send("Page.bringToFront").catch(() => undefined);
    await evaluate(page, `document.querySelector("#account").focus()`);
    await typeText(page, "x");
    const suggestion = await retry(async () => evaluate(worker, `chrome.storage.session.get("autoTypeRecordSuggestion").then((result) => result.autoTypeRecordSuggestion ?? null)`), "Typing into the rule-less login form did not produce a recording suggestion");
    assert.equal(suggestion.url, RECORD_URL);
    assert.equal(await evaluate(worker, `chrome.action.getBadgeText({ tabId: ${suggestion.tabId} })`), "記");
    assert.equal(await recordingState(), null, "A suggestion must never start a recording by itself");
    checkpoint("Typing into a rule-less login form only *suggested* recording (badge 記), nothing was recorded");
    await page.send("Page.reload");
    await retry(async () => (await evaluate(page, `document.querySelector("#account")?.value`)) === "", "Recording fixture did not reset");

    // (2) Start recording from the popup (the suggestion text is shown, the click is the human's decision).
    const startPopupTarget = await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker);
    const startPopup = await attach(startPopupTarget, clients);
    const suggestText = await retry(async () => evaluate(startPopup, `document.querySelector(".record-suggest")?.textContent ?? null`), "Popup did not show the recording suggestion");
    assert.match(suggestText, /記録しますか/u);
    await evaluate(startPopup, `document.querySelector("#record-start").click()`);
    const started = await retry(async () => { const state = await recordingState(); return state?.phase === "recording" ? state : null; }, "Recording did not start");
    assert.equal(started.scopeUrl, RECORD_URL);
    await retry(async () => evaluate(startPopup, `/記録中/u.test(document.querySelector("#macro-record-body")?.textContent ?? "")`), "Popup did not switch to the recording view");
    await ensureTargetClosed(debugPort, startPopupTarget.id);
    checkpoint("Recording started from the popup (scope https://record-e2e.test/login)");

    // (3) The human (here: trusted CDP key events) types the ID, clicks Next, types the password in the new
    // document, presses Enter.
    await page.send("Page.bringToFront").catch(() => undefined);
    await evaluate(page, `document.querySelector("#account").focus()`);
    await typeText(page, RECORD_TYPED_ID);
    await retry(async () => (await recordingState())?.events.some((event) => event.kind === "input"), "Typing the ID was not recorded as an input event");
    await evaluate(page, `document.querySelector("#step1 button").click()`);
    await retry(async () => (await evaluate(page, "location.href")) === RECORD_PASSWORD_URL, "次へ did not navigate to the password document");
    await retry(async () => { const state = await recordingState(); return state?.events.some((event) => event.kind === "navigate" && event.url === RECORD_PASSWORD_URL) && state.url === RECORD_PASSWORD_URL; }, "The recorder did not follow the new document");
    await evaluate(page, `document.querySelector("#password").focus()`);
    await typeText(page, RECORD_TYPED_PASSWORD);
    await retry(async () => (await recordingState())?.events.filter((event) => event.kind === "input").length === 2, "Typing the password was not recorded");
    await pressEnter(page);
    await retry(async () => (await evaluate(page, "location.href")) === RECORD_HOME_URL, "Enter did not submit the password document");
    const proposed = await retry(async () => { const state = await recordingState(); return state?.phase === "proposed" ? state : null; }, "Recording did not finish on the form-less /home document").catch(async (error) => {
      throw new Error(`${error.message}; recording=${JSON.stringify(await recordingState())}`);
    });
    // A next document that takes 250 ms or more to appear is recorded as {WAIT:n} (auto-type-record.js); on a busy PC it can.
    assert.match(proposed.proposal.sequence, /^\{USERNAME\}\{NEXT\}(?:\{WAIT:\d+\})?\{PASSWORD\}\{ENTER\}$/u);
    assert.equal(proposed.proposal.stageCount, 2);
    assert.equal(proposed.proposal.scopeUrl, RECORD_URL);
    assert.deepEqual(proposed.proposal.idpOrigins, []);
    assert.equal(proposed.finishReason, "DONE");
    assert.doesNotMatch(JSON.stringify(proposed), new RegExp(`${RECORD_TYPED_ID}|${RECORD_TYPED_PASSWORD}|typed-by`, "u"));
    checkpoint(`Hand-typed two-document login was recorded as ${proposed.proposal.sequence} (2 stages) without any typed character`);

    // (4) Save as this site's macro: the unlocked session entry gets the rule now; the PWA pulls the same proposal.
    const savePopupTarget = await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker);
    const savePopup = await attach(savePopupTarget, clients);
    const shownSequence = await retry(async () => evaluate(savePopup, `document.querySelector("#record-sequence")?.textContent ?? null`), "Popup did not show the proposed sequence");
    const recordedSequence = proposed.proposal.sequence;
    assert.equal(shownSequence, recordedSequence);
    assert.equal(await evaluate(savePopup, `document.querySelector("#record-target").value`), "credential-record-e2e");
    await evaluate(savePopup, `document.querySelector("#record-save").click()`);
    await retry(async () => evaluate(savePopup, `/保存しました/u.test(document.querySelector("#macro-record-body")?.textContent ?? "")`), "Popup did not confirm the save");
    await ensureTargetClosed(debugPort, savePopupTarget.id);
    const savedRules = await evaluate(worker, `chrome.storage.session.get("unlockedVaultSession").then(({ unlockedVaultSession: session }) => session.credentials.find((item) => item.id === "credential-record-e2e").autoTypeRules.map((rule) => ({ sequence: rule.sequence, scopeUrl: rule.scopeUrl, scopeMode: rule.scopeMode, enabled: rule.enabled, steps: rule.steps.length })))`);
    assert.deepEqual(savedRules, [{ sequence: recordedSequence, scopeUrl: RECORD_URL, scopeMode: "exact", enabled: true, steps: recordedSequence.match(/\{[^}]+\}/gu).length }]);
    assert.equal(await recordingState(), null);
    await page.send("Page.navigate", { url: TEST_URL });
    await retry(async () => (await evaluate(page, "location.href")) === TEST_URL, "App-origin page did not load for the proposal pull");
    const pulled = await evaluate(page, `new Promise((resolve) => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, { type: "KV_MACRO_PROPOSALS" }, resolve))`);
    assert.equal(pulled?.ok, true);
    assert.equal(pulled.proposals.length, 1);
    assert.deepEqual({ entryId: pulled.proposals[0].entryId, sequence: pulled.proposals[0].sequence, scopeUrl: pulled.proposals[0].scopeUrl, idpOrigins: pulled.proposals[0].idpOrigins }, { entryId: "credential-record-e2e", sequence: recordedSequence, scopeUrl: RECORD_URL, idpOrigins: [] });
    const pulledAgain = await evaluate(page, `new Promise((resolve) => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, { type: "KV_MACRO_PROPOSALS" }, resolve))`);
    assert.deepEqual(pulledAgain.proposals, pulled.proposals);
    checkpoint("Saved the recorded macro to the session entry; the proposal remains available until the PWA confirms its encrypted write");

    slowRecordPasswordMs = 1500;
    // (5) Next hotkey replays the recorded macro: stage 1 fills the ID, Next (confirmed) -> new document ->
    // password, Enter (confirmed).
    await page.send("Page.navigate", { url: RECORD_URL });
    await retry(async () => (await evaluate(page, "location.href")) === RECORD_URL, "Recording fixture did not reload for the replay");
    await evaluate(page, `document.querySelector("#account").focus()`);
    await pressAutoTypeHotkey(page, worker);
    await retry(async () => (await evaluate(page, `document.querySelector("#account").value`)) === TEST_USERNAME, "Replay stage 1 did not fill the ID from the saved entry").catch(async (error) => {
      const workerState = await evaluate(worker, `chrome.storage.session.get(["autoTypeNotice", "autoTypeExecutions", "autoTypeSubmitPending"]).then((value) => ({ notice: value.autoTypeNotice ?? null, executions: Object.values(value.autoTypeExecutions ?? {}).map((item) => ({ phase: item.phase, abortReason: item.abortReason ?? null })), pending: value.autoTypeSubmitPending ? 1 : 0 }))`).catch(() => ({ workerClosed: true }));
      throw new Error(`${error.message}; worker=${JSON.stringify(workerState)}`);
    });
    await closeConfirmPopup(await confirmAutoTypeStage(1, "next", /共有 \/ E2E \/ Record/));
    await retry(async () => (await evaluate(page, "location.href")) === RECORD_PASSWORD_URL, "Confirmed {NEXT} did not navigate to the password document");
    await retry(async () => (await evaluate(page, `document.querySelector("#password")?.value`)) === TEST_PASSWORD, "Replay stage 2 did not fill the password in the new document").catch(async (error) => {
      const workerState = await evaluate(worker, `chrome.storage.session.get(null).then((value) => Object.fromEntries(Object.entries(value).filter(([key]) => key.startsWith("autoType")).map(([key, item]) => [key, JSON.stringify(item).replace(/"(password|username|value)":"[^"]*"/gu, '"$1":"<redacted>"')])))`).catch((stateError) => `unreadable: ${stateError.message}`);
      throw new Error(`${error.message}; href=${await evaluate(page, "location.href").catch(() => "?")}; worker=${JSON.stringify(workerState)}`);
    });
    await closeConfirmPopup(await confirmAutoTypeStage(2, "enter", /共有 \/ E2E \/ Record/));
    await retry(async () => (await evaluate(page, "location.href")) === RECORD_HOME_URL, "Confirmed {ENTER} did not complete the recorded login");
    await retry(async () => (await evaluate(worker, `chrome.storage.session.get("autoTypeSubmitPending").then((result) => result.autoTypeSubmitPending ? 1 : 0)`)) === 0, "Replayed execution left a dangling submit confirmation");
    checkpoint("Alt+Shift+K replayed the recorded macro across two documents with one confirmation per stage");

    process.stdout.write(`PASS ${basename(executable)} unpacked extension + HTTPS/LAN policy + non-submit forms + ambiguous {NEXT} + recording mode\n`);
  } finally {
    for (const client of clients) client.close();
    if (mcpClient) await mcpClient.close().catch(() => undefined);
    if (mcpServer) await mcpServer.close().catch(() => undefined);
    if (bridge) await new Promise((resolvePromise) => bridge.close(resolvePromise));
    if (chromium) await chromium.shutdown().catch((error) => cleanupProblems.push(error.message));
  }
  // Reached only on a green run: a browser that did not exit is a failure, not a silent skip.
  if (cleanupProblems.length > 0) throw new Error(`cleanup problems: ${cleanupProblems.join("; ")}`);
}

await main();
