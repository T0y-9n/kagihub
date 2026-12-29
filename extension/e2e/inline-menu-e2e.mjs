import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomUUID, X509Certificate } from "node:crypto";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer as httpServer } from "node:http";
import { createServer as httpsServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  attach, closeTarget, ensureTargetClosed, evaluate, extensionDirectory, launchChromium, openActionPopup, openTarget, pressEnter, retry, targets, typeText,
} from "./harness.mjs";

let APP_ORIGIN;
let APP_URL;
let LOGIN_ORIGIN;
let LOGIN_URL;
let SUBMITTED_URL;
let FRAME_URL;
let OTHER_URL;
let HTTP_URL;

// Presses a button inside the extension frame. The product closes that frame right after a press (the action ran, or
// the visibility gate refused it), so on a busy PC the frame target can die before Runtime.evaluate answers and the
// harness reports "CDP target closed during Runtime.evaluate" (12-04: 266/276/287/304/553 failed 4 times in 6 runs
// under load). The press was delivered; what it did is checked by the lines that follow (field values, target gone).
async function pressInPageUi(client, expression) {
  try {
    return await evaluate(client, expression);
  } catch (error) {
    if (/^CDP target closed during Runtime.evaluate/u.test(error.message)) return true;
    throw error;
  }
}

async function pageUiTarget(debugPort, extensionId, mode) {
  return retry(async () => (await targets(debugPort)).find(target =>
    target.url.startsWith(`chrome-extension://${extensionId}/page-ui.html?mode=${mode}`)), `${mode} の拡張画面が出ませんでした`);
}

async function configureExtensionCopy() {
  const directory = await mkdtemp(join(tmpdir(), "kv-inline-menu-extension-"));
  await cp(extensionDirectory, directory, { recursive: true });
  const manifestPath = join(directory, "manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.host_permissions = [...new Set([...(manifest.host_permissions ?? []), `${LOGIN_ORIGIN}/*`])];
  manifest.optional_permissions = (manifest.optional_permissions ?? []).filter(permission => permission !== "privacy");
  manifest.permissions = [...new Set([...(manifest.permissions ?? []), "privacy"])];
  await writeFile(manifestPath, JSON.stringify(manifest));
  return directory;
}

const b64url = bytes => Buffer.from(bytes).toString("base64url");

async function sealUseOnlyLogin(publicKeyBase64url, ids, allowedOrigins, username, secretValue) {
  const recipient = await crypto.subtle.importKey("raw", Buffer.from(publicKeyBase64url, "base64url"),
    { name: "ECDH", namedCurve: "P-256" }, false, []);
  const sender = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: recipient }, sender.privateKey, 256);
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const hkdf = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
  const wrap = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt,
    info: new TextEncoder().encode("key-vault-use-only-v1") }, hkdf, 256);
  const aes = await crypto.subtle.importKey("raw", wrap, "AES-GCM", false, ["encrypt"]);
  const aad = new TextEncoder().encode(JSON.stringify([1, ids.shareId, ids.entryRef, ids.deviceId, ids.fillKeyId, 1, allowedOrigins]));
  const body = new TextEncoder().encode(JSON.stringify({ fields: [
    { purpose: "username", value: username }, { purpose: "password", value: secretValue },
  ], macro_id: null }));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce,
    additionalData: aad, tagLength: 128 }, aes, body));
  return {
    schema_version: 1, share_id: ids.shareId, entry_ref: ids.entryRef, recipient_device_id: ids.deviceId,
    device_fill_key_id: ids.fillKeyId, capsule_revision: 1, algorithm: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
    sender_public_key: b64url(await crypto.subtle.exportKey("raw", sender.publicKey)), salt: b64url(salt), nonce: b64url(nonce),
    ciphertext: b64url(ciphertext), ciphertext_sha256: createHash("sha256").update(ciphertext).digest("hex"),
  };
}

function createTlsMaterial(directory) {
  const certPath = join(directory, "localhost-cert.pem");
  const keyPath = join(directory, "localhost-key.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", keyPath, "-out", certPath], {
    env: { ...process.env, MSYS_NO_PATHCONV: "1" }, stdio: "ignore", windowsHide: true,
  });
  return Promise.all([readFile(certPath), readFile(keyPath)]).then(([cert, key]) => ({
    cert, key,
    spkiPin: createHash("sha256").update(new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" })).digest("base64"),
  }));
}

async function listen(server) {
  await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
  return server.address().port;
}

async function closeServer(server) {
  await new Promise(resolve => server.close(resolve));
}

async function main() {
  const clients = [];
  const servers = [];
  const temporaryDirectories = [];
  let extensionPath;
  let chromium;
  const cleanupProblems = [];
  try {
    const tlsDirectory = await mkdtemp(join(tmpdir(), "kv-inline-menu-tls-"));
    temporaryDirectories.push(tlsDirectory);
    const tls = await createTlsMaterial(tlsDirectory);
    const pageDirectory = fileURLToPath(new URL("./pages/", import.meta.url));
    const [loginPage, submittedPage, blockedSubmittedPage, framePage, vaultPage, hijackPage, catcherPage] = await Promise.all([
      "inline-login.html", "inline-submitted.html", "inline-submitted-blocked.html", "inline-frame.html", "inline-vault.html",
      "inline-hijack.html", "inline-catcher.html",
    ].map(name => readFile(join(pageDirectory, name), "utf8")));
    let otherOrigin = "";
    const handleRequest = async (request, response) => {
      if (request.method === "POST") request.resume();
      const pathname = new URL(request.url, "https://localhost").pathname;
      const content = pathname === "/login" ? loginPage
        : pathname === "/submitted" ? submittedPage
          : pathname === "/submitted-blocked" ? blockedSubmittedPage
          : pathname === "/frame" ? framePage.replace("{{OTHER_ORIGIN}}", otherOrigin)
            : pathname === "/vault" ? vaultPage
              : pathname === "/hijack" ? hijackPage
                : pathname === "/catcher" ? catcherPage : null;
      response.writeHead(content ? 200 : 404, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      response.end(content ?? "Not found");
    };
    const createHandler = () => (request, response) => {
      void handleRequest(request, response).catch(() => {
        if (!response.headersSent) response.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
        response.end("Server error");
      });
    };
    const otherServer = httpsServer({ cert: tls.cert, key: tls.key }, createHandler());
    servers.push(otherServer);
    const otherPort = await listen(otherServer);
    otherOrigin = `https://127.0.0.1:${otherPort}`;
    OTHER_URL = `${otherOrigin}/login`;
    const secureServer = httpsServer({ cert: tls.cert, key: tls.key }, createHandler());
    servers.push(secureServer);
    const securePort = await listen(secureServer);
    APP_ORIGIN = `https://localhost:${securePort}`;
    APP_URL = `${APP_ORIGIN}/vault`;
    LOGIN_ORIGIN = APP_ORIGIN;
    LOGIN_URL = `${LOGIN_ORIGIN}/login`;
    SUBMITTED_URL = `${LOGIN_ORIGIN}/submitted`;
    FRAME_URL = `${LOGIN_ORIGIN}/frame`;
    const insecureServer = httpServer(createHandler());
    servers.push(insecureServer);
    const insecurePort = await listen(insecureServer);
    HTTP_URL = `http://localhost:${insecurePort}/login`;
    extensionPath = await configureExtensionCopy();
    chromium = await launchChromium({ profilePrefix: "key-vault-inline-menu-e2e-", clients, headless: true,
      extensionPath, certificateSpkiPins: [tls.spkiPin] });
    const { debugPort, extensionId } = chromium;
    let { worker } = chromium;
    const appTarget = await openTarget(debugPort, "about:blank");
    const app = await attach(appTarget, clients, ["Page", "Runtime"]);
    const loginTarget = await openTarget(debugPort, "about:blank");
    const login = await attach(loginTarget, clients, ["Page", "Runtime"]);
    const pageErrors = [];
    login.on("Runtime.exceptionThrown", event => pageErrors.push(event.exceptionDetails?.exception?.description ?? event.exceptionDetails?.text ?? "unknown"));

    const navigate = async (page, url) => {
      await page.send("Page.navigate", { url });
      await retry(async () => (await evaluate(page, "document.readyState === 'complete' && location.href")) === url,
        `ページを開けませんでした: ${url}`);
    };
    const waitForInlineHost = async url => retry(async () => evaluate(worker, `(async () => {
      const [tab] = await chrome.tabs.query({ url: ${JSON.stringify(url)} });
      if (!tab?.id) return false;
      const [result] = await chrome.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] },
        func: () => Boolean(globalThis.__keyVaultInlineMenuHostInstalled && globalThis.__keyVaultLoginFieldDetection) });
      return result?.result === true;
    })()`), `ページ内の鍵ハブ hostが登録されませんでした: ${url}`);
    const clickField = async (page, selector) => {
      const point = await evaluate(page, `(() => { const rect = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 }; })()`);
      await page.send("Input.dispatchMouseEvent", { type: "mousePressed", x: point.x, y: point.y, button: "left", clickCount: 1 });
      await page.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: point.x, y: point.y, button: "left", clickCount: 1 });
    };
    await navigate(app, APP_URL);
    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({ appOrigin: APP_ORIGIN, aiBrokerEnabled: false })} })`);

    const title = `試験項目-${randomUUID().slice(0, 8)}`;
    const username = `利用者-${randomUUID().slice(0, 8)}`;
    const secretValue = ["実", "の", "合", "言", "葉"].join("");
    const credential = {
      id: randomUUID(), title, space: "personal", path: `個人 / ${title}`, username,
      password: secretValue, urls: [LOGIN_URL], autoTypeRules: [], idpOrigins: [], extraFields: [],
      searchMetadata: { title, aliases: [], purpose: "", hosts: ["localhost"] },
    };
    const secondCredential = {
      ...credential, id: randomUUID(), title: `二つ目-${randomUUID().slice(0, 8)}`,
      path: "個人 / 二つ目", username: `利用者二-${randomUUID().slice(0, 8)}`,
    };
    // Per-item browser handling (KeePassXC BrowserHideEntry / Bitwarden match detection).
    // The app never hands a "never" item to the extension, and the extension refuses a session that carries one,
    // so it cannot reach the inline menu at all. "exactHost" on the same host must still be offered.
    const neverTitle = `出さない項目-${randomUUID().slice(0, 8)}`;
    const neverCredential = {
      ...credential, id: randomUUID(), title: neverTitle, path: `個人 / ${neverTitle}`,
      username: `出さない利用者-${randomUUID().slice(0, 8)}`, browserFill: { mode: "never" },
    };
    const refusedSync = await evaluate(app, `new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_SYNC_SESSION", credentials: [credential, neverCredential], expiresAt: Date.now() + 300_000,
    })}, resolve))`);
    assert.deepEqual(refusedSync, { ok: false, error: "INVALID_CREDENTIAL" }, "ブラウザで出さない項目を含む同期を拡張が受け取りました");
    const exactHostTitle = `同じホスト-${randomUUID().slice(0, 8)}`;
    const exactHostCredential = {
      ...credential, id: randomUUID(), title: exactHostTitle, path: `個人 / ${exactHostTitle}`,
      username: `同じホストの利用者-${randomUUID().slice(0, 8)}`, browserFill: { mode: "exactHost" },
    };
    const syncResponse = await evaluate(app, `new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_SYNC_SESSION", credentials: [credential, secondCredential, exactHostCredential], expiresAt: Date.now() + 300_000,
    })}, resolve))`);
    assert.equal(syncResponse?.ok, true);
    const useOnlyTitle = `共有項目-${randomUUID().slice(0, 8)}`;
    const useOnlyUsername = `共有利用者-${randomUUID().slice(0, 8)}`;
    const useOnlySecret = ["共", "有", "の", "合", "言", "葉"].join("");
    const fillKey = await evaluate(app, `new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, { type: "KV_USE_ONLY_FILL_KEY_PUBLIC" }, resolve))`);
    assert.equal(fillKey?.ok, true);
    const useOnlyIds = { shareId: randomUUID(), entryRef: randomUUID(), deviceId: randomUUID(), fillKeyId: fillKey.device_fill_key_id };
    const useOnlyCapsule = await sealUseOnlyLogin(fillKey.public_key_base64url, useOnlyIds, [LOGIN_ORIGIN], useOnlyUsername, useOnlySecret);
    const useOnlyCatalog = await evaluate(app, `new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_USE_ONLY_CATALOG", catalog: [{ catalog: { share_id: useOnlyIds.shareId, entry_ref: useOnlyIds.entryRef,
        display_title: useOnlyTitle, category_path: "共有 / ログイン", allowed_origins: [LOGIN_ORIGIN], usable: true },
      revision: 1, capsule: useOnlyCapsule }],
    })}, resolve))`);
    assert.equal(useOnlyCatalog?.ok, true);

    await navigate(login, LOGIN_URL);
    await waitForInlineHost(LOGIN_URL);
    // Any HTTPS page could probe the extension's fixed id to learn it is installed. Nothing of the page UI may load
    // from that fixed id, and the module the frame imports must not be exposed to web pages at all.
    const probed = await evaluate(login, `Promise.all(["page-ui.html", "page-ui.js", "page-ui.css", "password-saving.js"].map(name =>
      fetch("chrome-extension://${extensionId}/" + name).then(response => name + ":" + response.status, () => null))).then(list => list.filter(Boolean))`);
    assert.deepEqual(probed, [], "ページから拡張の固定IDでファイルを読めました");
    await clickField(login, "#user");
    const inlineTarget = await pageUiTarget(debugPort, extensionId, "inline").catch(async error => {
      const state = await evaluate(worker, `(async () => {
        const [tab] = await chrome.tabs.query({ url: ${JSON.stringify(LOGIN_URL)} });
        const probe = tab?.id ? await chrome.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, func: async () => ({
          host: Boolean(globalThis.__keyVaultInlineMenuHostInstalled),
          detector: Boolean(globalThis.__keyVaultLoginFieldDetection),
          active: document.activeElement?.id ?? null,
          detection: (() => { const value = globalThis.__keyVaultLoginFieldDetection?.detectStandardLoginForm?.(); return value ? { ok: value.ok, error: value.error, username: value.usernameField?.id, secret: value.passwordField?.id } : null; })(),
          frames: [...document.querySelectorAll("iframe")].map(frame => frame.src),
          direct: await chrome.runtime.sendMessage({ type: "KV_PAGE_UI_OPEN" }).catch(reason => ({ thrown: String(reason) })),
        }) }) : [];
        return { tab: tab ? { id: tab.id, active: tab.active, url: tab.url } : null, probe };
      })()`);
      throw new Error(`${error.message}; state=${JSON.stringify(state)}; pageErrors=${JSON.stringify(pageErrors)}`, { cause: error });
    });
    let inline = await attach(inlineTarget, clients, ["Runtime"]);
    const inlineState = await retry(async () => {
      const state = await evaluate(inline, `({ text: document.body.innerText, ready: Boolean(document.querySelector("[data-candidate-id]")) })`);
      return state.ready ? state : null;
    }, "一致する候補が拡張の iframe に出ませんでした");
    assert.match(inlineState.text, new RegExp(title, "u"));
    assert.match(inlineState.text, new RegExp(username, "u"));
    assert.match(inlineState.text, new RegExp(useOnlyTitle, "u"));
    assert.match(inlineState.text, new RegExp(exactHostTitle, "u"), "同じホストの exactHost の項目が候補に出ませんでした");
    assert.equal(inlineState.text.includes(neverTitle), false, "ブラウザで出さない項目が候補に出ました");
    const pageText = await evaluate(login, `({ text: document.documentElement.innerText, html: document.documentElement.outerHTML })`);
    assert.equal(pageText.text.includes(title) || pageText.text.includes(username), false, "候補の文字がページ本文へ出ました");
    assert.equal(pageText.html.includes(title) || pageText.html.includes(username), false, "候補の文字がページDOMへ出ました");
    assert.deepEqual(await evaluate(login, `({ user: document.querySelector("#user").value, secret: document.querySelector("#secret").value })`),
      { user: "", secret: "" }, "候補を開いただけで値が入りました");
    const selectedBeforeSpoof = await evaluate(inline, `document.querySelector('[aria-selected="true"]')?.dataset.candidateId`);
    await evaluate(login, `document.querySelector('iframe[src^="chrome-extension://"]')?.contentWindow.postMessage({ channel: "key-vault-page-ui-v1", type: "move", direction: 1 }, "*")`);
    await new Promise(resolve => setTimeout(resolve, 100));
    assert.equal(await evaluate(inline, `document.querySelector('[aria-selected="true"]')?.dataset.candidateId`), selectedBeforeSpoof,
      "ページの台本が候補選択を動かしました");
    await evaluate(login, `document.querySelector('iframe[src^="chrome-extension://"]').style.setProperty("filter", "opacity(0)", "important")`);
    await pressInPageUi(inline, `(() => { document.querySelector("[data-candidate-id]").click(); return true; })()`);
    await new Promise(resolve => setTimeout(resolve, 200));
    assert.deepEqual(await evaluate(login, `({ user: document.querySelector("#user").value, secret: document.querySelector("#secret").value })`),
      { user: "", secret: "" }, "視覚効果で不可視になった候補から値が入りました");
    const toolbarNotice = "鍵ハブ: ツールバーの鍵ハブから選んでください";
    await retry(async () => {
      const { root } = await login.send("DOM.getDocument", { depth: -1, pierce: true });
      return JSON.stringify(root).includes(toolbarNotice);
    }, "ツールバーへの案内が表示されませんでした");
    const screenshotDir = process.env.KV_INLINE_MENU_SCREENSHOTS;
    if (screenshotDir) {
      await mkdir(screenshotDir, { recursive: true });
      for (const [width, height] of [[1366, 768], [1180, 820], [1000, 760], [830, 700]]) {
        await login.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
        const { data } = await login.send("Page.captureScreenshot", { format: "png" });
        await writeFile(join(screenshotDir, "toolbar-notice-" + width + ".png"), Buffer.from(data, "base64"));
      }
      await login.send("Emulation.clearDeviceMetricsOverride");
    }
    await evaluate(login, `document.querySelector("#outside").focus()`);
    await retry(async () => !(await targets(debugPort)).some(target => target.id === inlineTarget.id), "透明化試験後の候補が閉じませんでした");
    await clickField(login, "#user");
    const maskedInlineTarget = await pageUiTarget(debugPort, extensionId, "inline");
    const maskedInline = await attach(maskedInlineTarget, clients, ["Runtime"]);
    await evaluate(login, `document.querySelector('iframe[src^="chrome-extension://"]').style.setProperty("mask-image", "linear-gradient(transparent, transparent)", "important")`);
    await pressInPageUi(maskedInline, `(() => { document.querySelector("[data-candidate-id]").click(); return true; })()`);
    await new Promise(resolve => setTimeout(resolve, 200));
    assert.deepEqual(await evaluate(login, `({ user: document.querySelector("#user").value, secret: document.querySelector("#secret").value })`),
      { user: "", secret: "" }, "maskで不可視になった候補から値が入りました");
    await evaluate(login, `document.querySelector("#outside").focus()`);
    await retry(async () => !(await targets(debugPort)).some(target => target.id === maskedInlineTarget.id), "mask試験後の候補が閉じませんでした");
    await clickField(login, "#user");
    const shrunkenInlineTarget = await pageUiTarget(debugPort, extensionId, "inline");
    const shrunkenInline = await attach(shrunkenInlineTarget, clients, ["Runtime"]);
    await evaluate(login, `(() => { const frame = document.querySelector('iframe[src^="chrome-extension://"]');
      frame.style.setProperty("width", "24px", "important"); frame.style.setProperty("height", "24px", "important"); })()`);
    await pressInPageUi(shrunkenInline, `(() => { document.querySelector("[data-candidate-id]").click(); return true; })()`);
    await new Promise(resolve => setTimeout(resolve, 200));
    assert.deepEqual(await evaluate(login, `({ user: document.querySelector("#user").value, secret: document.querySelector("#secret").value })`),
      { user: "", secret: "" }, "細片へ縮められた候補から値が入りました");
    await evaluate(login, `document.querySelector("#outside").focus()`);
    await retry(async () => !(await targets(debugPort)).some(target => target.id === shrunkenInlineTarget.id), "縮小試験後の候補が閉じませんでした");
    await clickField(login, "#user");
    inline = await attach(await pageUiTarget(debugPort, extensionId, "inline"), clients, ["Runtime"]);
    await retry(async () => pressInPageUi(inline, `(() => { const button = document.querySelector("[data-candidate-id]"); if (!button || button.disabled) return false; button.click(); return true; })()`),
      "候補を押せる状態になりませんでした");
    await retry(async () => evaluate(login, `document.querySelector("#user").value === ${JSON.stringify(username)} && document.querySelector("#secret").value === ${JSON.stringify(secretValue)}`),
      "候補を押してもIDと合言葉が入りませんでした");

    await evaluate(login, `document.querySelector("#user").value = ""; document.querySelector("#secret").value = ""; document.querySelector("#outside").focus()`);
    await clickField(login, "#user");
    const useOnlyInlineTarget = await pageUiTarget(debugPort, extensionId, "inline");
    const useOnlyInline = await attach(useOnlyInlineTarget, clients, ["Runtime"]);
    await retry(async () => pressInPageUi(useOnlyInline, `(() => { const button = document.querySelector('[data-kind="use-only"]'); if (!button || button.disabled) return false; button.click(); return true; })()`),
      "自動入力専用の候補を押せませんでした");
    await retry(async () => evaluate(login, `document.querySelector("#user").value === ${JSON.stringify(useOnlyUsername)} && document.querySelector("#secret").value === ${JSON.stringify(useOnlySecret)}`),
      "自動入力専用の候補からIDと合言葉が入りませんでした");

    await evaluate(login, `document.querySelector("#user").value = ""; document.querySelector("#secret").value = ""; document.querySelector("#outside").focus()`);
    await clickField(login, "#user");
    await pageUiTarget(debugPort, extensionId, "inline");
    for (const [key, code, keyCode] of [["ArrowUp", "ArrowUp", 38], ["ArrowDown", "ArrowDown", 40], ["Enter", "Enter", 13]]) {
      await login.send("Input.dispatchKeyEvent", { type: "keyDown", key, code, windowsVirtualKeyCode: keyCode });
      await login.send("Input.dispatchKeyEvent", { type: "keyUp", key, code, windowsVirtualKeyCode: keyCode });
    }
    await retry(async () => evaluate(login, `document.querySelector("#user").value === ${JSON.stringify(username)} && document.querySelector("#secret").value === ${JSON.stringify(secretValue)}`),
      "上下キーとEnterで候補を入れられませんでした").catch(async error => {
      const pageState = await evaluate(login, `({ active: document.activeElement?.tagName, user: document.querySelector("#user").value,
        secretLength: document.querySelector("#secret").value.length, frames: [...document.querySelectorAll("iframe")].map(frame => ({ src: frame.src,
          display: getComputedStyle(frame).display, visibility: getComputedStyle(frame).visibility, opacity: getComputedStyle(frame).opacity,
          filter: getComputedStyle(frame).filter, mask: getComputedStyle(frame).maskImage })) })`);
      const inlineTargetNow = (await targets(debugPort)).find(target => target.url.includes("page-ui.html?mode=inline"));
      const frameState = inlineTargetNow ? await attach(inlineTargetNow, clients, ["Runtime"]).then(client => evaluate(client,
        `({ text: document.body.innerText, selected: document.querySelector('[aria-selected="true"]')?.textContent, active: document.activeElement?.textContent })`)).catch(() => null) : null;
      throw new Error(`${error.message}; page=${JSON.stringify(pageState)}; frame=${JSON.stringify(frameState)}; errors=${JSON.stringify(pageErrors)}`, { cause: error });
    });

    await evaluate(login, `document.querySelector("#outside").focus()`);
    await clickField(login, "#user");
    await pageUiTarget(debugPort, extensionId, "inline");
    await clickField(login, "#outside");
    await retry(async () => !(await targets(debugPort)).some(target => target.url.includes("page-ui.html?mode=inline")), "外側を押しても候補が閉じませんでした");

    await clickField(login, "#secret");
    await pageUiTarget(debugPort, extensionId, "inline");
    await login.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
    await login.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
    await retry(async () => !(await targets(debugPort)).some(target => target.url.includes("page-ui.html?mode=inline")), "欄から焦点が外れても候補が閉じませんでした");

    await evaluate(login, `document.querySelector("#user").focus()`);
    await pageUiTarget(debugPort, extensionId, "inline");
    await login.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await login.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await retry(async () => !(await targets(debugPort)).some(target => target.url.includes("page-ui.html?mode=inline")), "Escで候補が閉じませんでした");

    await evaluate(app, `new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, { type: "KV_LOCK" }, resolve))`);
    await evaluate(login, `document.querySelector("#secret").focus()`);
    const lockedTarget = await pageUiTarget(debugPort, extensionId, "inline");
    const locked = await attach(lockedTarget, clients, ["Runtime"]);
    assert.equal(await retry(async () => evaluate(locked, `document.body.innerText.includes("鍵ハブを解錠")`), "未解錠の一行が出ませんでした"), true);

    // A page that re-points the Key Vault iframe at its own document must not receive the host's MessagePort,
    // and so must never be handed a gate proof it could replay through another page-ui frame.
    await navigate(login, `${LOGIN_ORIGIN}/hijack`);
    await waitForInlineHost(`${LOGIN_ORIGIN}/hijack`);
    await clickField(login, "#user");
    await retry(async () => evaluate(login, "window.__hijack.navigated"), "乗っ取り頁が候補の iframe を見つけませんでした");
    await new Promise(resolve => setTimeout(resolve, 1500));
    assert.deepEqual(await evaluate(login, "({ connected: window.__hijack.connected, proof: window.__hijack.proof })"),
      { connected: false, proof: false }, "ページの文書へ拡張の通信口か押下の証明が渡りました");

    await navigate(login, HTTP_URL);
    await evaluate(login, `document.querySelector("#user").focus()`);
    await new Promise(resolve => setTimeout(resolve, 600));
    assert.equal((await targets(debugPort)).some(target => target.url.includes("page-ui.html?mode=inline")), false, "HTTP頁に候補が出ました");

    await navigate(login, FRAME_URL);
    await waitForInlineHost(FRAME_URL);
    const otherTarget = await retry(async () => (await targets(debugPort)).find(target => target.url === OTHER_URL), "別origin iframeが読み込まれませんでした");
    const other = await attach(otherTarget, clients, ["Runtime"]);
    await evaluate(other, `document.querySelector("#user").focus()`);
    await new Promise(resolve => setTimeout(resolve, 600));
    assert.equal((await targets(debugPort)).some(target => target.url.includes("page-ui.html?mode=inline")), false, "別origin iframeに候補が出ました");

    const resync = await evaluate(app, `new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_SYNC_SESSION", credentials: [credential, secondCredential], expiresAt: Date.now() + 300_000,
    })}, resolve))`);
    assert.equal(resync?.ok, true);
    const vaultBinding = crypto.randomUUID().replaceAll("-", "").padEnd(43, "A").slice(0, 43);
    await evaluate(worker, `chrome.storage.local.set({ passwordCaptureVaultBinding: ${JSON.stringify(vaultBinding)} })`);
    const captureSessionId = randomUUID();
    const captureRegistered = await evaluate(app, `(async () => {
      const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
      const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
      const publicKey = btoa(String.fromCharCode(...raw)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
      return new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, {
        type: "KV_PASSWORD_CAPTURE_SESSION", id: ${JSON.stringify(captureSessionId)}, publicKey,
        vaultBinding: ${JSON.stringify(vaultBinding)}, expiresAt: Date.now() + 240_000,
      }, resolve));
    })()`);
    assert.equal(captureRegistered?.ok, true);

    await navigate(login, LOGIN_URL);
    await waitForInlineHost(LOGIN_URL);
    const loginTabId = await evaluate(worker, `chrome.tabs.query({}).then(tabs => tabs.find(tab => tab.url === ${JSON.stringify(LOGIN_URL)})?.id ?? null)`);
    await evaluate(worker, `chrome.tabs.update(${loginTabId}, { active: true })`);
    const popupTarget = await openActionPopup(worker, debugPort, extensionId);
    const popup = await attach(popupTarget, clients, ["Runtime"]);
    await retry(async () => evaluate(popup, `Boolean(globalThis.chrome?.runtime?.sendMessage)`), "拡張の小窓が初期化されませんでした");
    const enabled = await evaluate(popup, `chrome.runtime.sendMessage({ type: "KV_PASSWORD_CAPTURE_ENABLE", tabId: ${loginTabId}, origin: ${JSON.stringify(LOGIN_ORIGIN)}, enabled: true })`);
    assert.equal(enabled?.ok, true, JSON.stringify(enabled));
    await ensureTargetClosed(debugPort, popupTarget.id);
    await navigate(login, LOGIN_URL);
    await waitForInlineHost(LOGIN_URL);
    await clickField(login, "#user");
    await typeText(login, username);
    await evaluate(login, `document.querySelector("#secret").focus()`);
    await typeText(login, secretValue);
    await pressEnter(login);
    await retry(async () => (await evaluate(login, "location.href")) === SUBMITTED_URL, "送信後の頁へ移りませんでした");
    const bannerTarget = await pageUiTarget(debugPort, extensionId, "capture").catch(async error => {
      const state = await evaluate(worker, `(async () => {
        const stored = await chrome.storage.session.get(["passwordCaptureQueue", "passwordCaptureLockedQueue"]);
        const tabs = await chrome.tabs.query({});
        const scripts = await chrome.scripting.getRegisteredContentScripts({ ids: ["keyVaultPasswordCapture"] });
        const notices = await chrome.notifications.getAll();
        return { queue: Array.isArray(stored.passwordCaptureQueue) ? stored.passwordCaptureQueue.length : -1,
          locked: Array.isArray(stored.passwordCaptureLockedQueue) ? stored.passwordCaptureLockedQueue.length : -1,
          tabs: tabs.map(tab => ({ id: tab.id, active: tab.active, url: tab.url })), scripts: scripts.map(script => script.matches),
          notices: Object.keys(notices) };
      })()`);
      const pageState = await evaluate(login, `({ url: location.href, frames: [...document.querySelectorAll("iframe")].map(frame => frame.src) })`);
      throw new Error(`${error.message}; state=${JSON.stringify(state)}; page=${JSON.stringify(pageState)}; errors=${JSON.stringify(pageErrors)}`, { cause: error });
    });
    const banner = await attach(bannerTarget, clients, ["Runtime"]);
    const bannerText = await retry(async () => {
      const text = await evaluate(banner, "document.body.innerText");
      return text.includes("鍵ハブに保存") ? text : null;
    }, "保存の帯が出ませんでした");
    assert.match(bannerText, /鍵ハブに保存/u);
    assert.match(bannerText, new RegExp(username, "u"));
    assert.equal(bannerText.includes(secretValue), false, "保存の帯に合言葉が出ました");
    assert.match(bannerText, /ブラウザの保存の案内を止めて鍵ハブにまとめる/u);
    assert.equal(await evaluate(worker, `chrome.notifications.getAll().then(items => Object.keys(items).some(id => id.startsWith("key-vault-password-capture-")))`), false,
      "ページ内の保存帯を出せた時にも予備の通知が出ました");
    await evaluate(login, `(() => {
      const form = document.createElement("form");
      const user = document.createElement("input"); user.autocomplete = "username";
      const secret = document.createElement("input"); secret.type = "password"; secret.autocomplete = "current-password";
      form.append(user, secret); document.body.append(form); user.focus();
    })()`);
    await new Promise(resolve => setTimeout(resolve, 200));
    assert.equal((await targets(debugPort)).some(target => target.id === bannerTarget.id), true,
      "保存帯がログイン欄への焦点で消えました");
    assert.equal((await targets(debugPort)).some(target => target.url.includes("page-ui.html?mode=inline")), false,
      "保存帯の上へ入力候補が置き換わりました");
    await clickField(banner, '[data-action="disable-browser-saving"]');
    assert.equal(await retry(async () => evaluate(worker, `chrome.privacy.services.passwordSavingEnabled.get({}).then(value =>
      value.value === false && value.levelOfControl === "controlled_by_this_extension")`), "ブラウザの保存案内が鍵ハブ管理で止まりませんでした"), true);
    assert.equal(await retry(async () => evaluate(banner, `document.querySelector('[role="status"]')?.textContent.includes("止めました")`),
      "ブラウザの保存案内を止めた結果が表示されませんでした"), true);
    await retry(async () => pressInPageUi(banner, `(() => { const button = document.querySelector('[data-action="save"]'); if (!button || button.disabled) return false; button.click(); return true; })()`),
      "鍵ハブに保存する操作が押せませんでした");
    const listed = await evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, { type: "KV_PASSWORD_CAPTURE_LIST", sessionId: ${JSON.stringify(captureSessionId)} })`);
    assert.equal(listed?.ok, true);
    assert.equal(listed.candidates.length, 1, "保存の帯から金庫へ渡す候補が残っていません");
    const selected = listed.candidates[0];
    const opened = await evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_PASSWORD_CAPTURE_OPEN", sessionId: captureSessionId, id: selected.id, origin: LOGIN_ORIGIN,
    })})`);
    assert.equal(opened?.ok, true);
    const acknowledged = await evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_PASSWORD_CAPTURE_ACK", sessionId: captureSessionId, ids: [selected.id],
    })})`);
    assert.equal(acknowledged?.ok, true);

    await evaluate(worker, `chrome.tabs.update(${loginTabId}, { active: true })`);
    await navigate(login, LOGIN_URL);
    await waitForInlineHost(LOGIN_URL);
    await evaluate(login, `document.querySelector("form").action = "/submitted-blocked"; document.querySelector("#user").focus()`);
    await typeText(login, `${username}-通知`);
    await evaluate(login, `document.querySelector("#secret").focus()`);
    await typeText(login, secretValue);
    await pressEnter(login);
    await retry(async () => (await evaluate(login, "location.pathname")) === "/submitted-blocked", "帯を置けない送信後頁へ移りませんでした");
    const fallbackNotice = await retry(async () => {
      const notification = await evaluate(worker, `chrome.notifications.getAll().then(items => Object.keys(items).some(id => id.startsWith("key-vault-password-capture-")))`);
      const popup = (await targets(debugPort)).find(target => target.url === `chrome-extension://${extensionId}/popup.html`);
      return notification || popup || null;
    }, "帯を置けない時に予備の小窓または通知が出ませんでした");
    assert.equal((await targets(debugPort)).some(target => target.url.includes("page-ui.html?mode=capture")), false,
      "帯を除去する頁に拡張画面が残りました");
    const fallbackListed = await evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, { type: "KV_PASSWORD_CAPTURE_LIST", sessionId: ${JSON.stringify(captureSessionId)} })`);
    assert.equal(fallbackListed?.ok, true);
    assert.equal(fallbackListed.candidates.length, 1, "通知へ戻った保存候補を取得できませんでした");
    const fallbackOpened = await evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_PASSWORD_CAPTURE_OPEN", sessionId: captureSessionId, id: fallbackListed.candidates[0].id, origin: LOGIN_ORIGIN,
    })})`);
    assert.equal(fallbackOpened?.ok, true);
    const fallbackAck = await evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_PASSWORD_CAPTURE_ACK", sessionId: captureSessionId, ids: [fallbackListed.candidates[0].id],
    })})`);
    assert.equal(fallbackAck?.ok, true, JSON.stringify(fallbackAck));
    if (typeof fallbackNotice === "object") await ensureTargetClosed(debugPort, fallbackNotice.id);
    await evaluate(worker, `chrome.notifications.getAll().then(items => Promise.all(Object.keys(items).map(id => chrome.notifications.clear(id))))`);

    const submitAgain = async suffix => {
      await evaluate(worker, `chrome.tabs.update(${loginTabId}, { active: true })`);
      await navigate(login, LOGIN_URL);
      await waitForInlineHost(LOGIN_URL);
      await evaluate(login, `document.querySelector("#user").focus()`);
      await typeText(login, `${username}-${suffix}`);
      await evaluate(login, `document.querySelector("#secret").focus()`);
      await typeText(login, secretValue);
      await pressEnter(login);
      await retry(async () => (await evaluate(login, "location.href")) === SUBMITTED_URL, "繰り返し送信後の頁へ移りませんでした");
      const target = await pageUiTarget(debugPort, extensionId, "capture").catch(async error => {
        const state = await evaluate(worker, `(async () => {
          const stored = await chrome.storage.session.get(["passwordCaptureQueue", "passwordCaptureLockedQueue"]);
          const notices = await chrome.notifications.getAll();
          const tabs = await chrome.tabs.query({});
          return { queue: stored.passwordCaptureQueue?.length ?? -1, locked: stored.passwordCaptureLockedQueue?.length ?? -1,
            notices: Object.keys(notices), tabs: tabs.map(tab => ({ id: tab.id, active: tab.active, url: tab.url })) };
        })()`);
        const pageState = await evaluate(login, `({ frames: [...document.querySelectorAll("iframe")].map(frame => frame.src), url: location.href })`);
        throw new Error(`${error.message}; state=${JSON.stringify(state)}; page=${JSON.stringify(pageState)}`, { cause: error });
      });
      const page = await attach(target, clients, ["Runtime"]);
      await retry(async () => (await evaluate(page, "document.body.innerText")).includes("鍵ハブに保存"), "繰り返し送信後の保存帯が出ませんでした");
      return { target, page };
    };

    const restartBanner = await submitAgain("再起動");
    const workerTarget = await retry(async () => (await targets(debugPort)).find(target =>
      target.type === "service_worker" && target.url === `chrome-extension://${extensionId}/background.js`), "workerが見つかりませんでした");
    await closeTarget(debugPort, workerTarget.id);
    await evaluate(login, `document.querySelector('iframe[src*="page-ui.html?mode=capture"]')?.remove()`);
    await retry(async () => !(await targets(debugPort)).some(target => target.id === restartBanner.target.id),
      "worker再起動後に古い保存帯が閉じませんでした");
    const restartedWorkerTarget = await retry(async () => (await targets(debugPort)).find(target =>
      target.type === "service_worker" && target.url === `chrome-extension://${extensionId}/background.js`), "workerが起き直しませんでした");
    worker = await attach(restartedWorkerTarget, clients, ["Runtime"]);
    const restartFallback = await retry(async () => {
      const notice = await evaluate(worker, `chrome.notifications.getAll().then(items => Object.keys(items).some(id => id.startsWith("key-vault-password-capture-")))`);
      const popup = (await targets(debugPort)).find(target => target.url === `chrome-extension://${extensionId}/popup.html`);
      return notice || popup || null;
    }, "worker再起動後に保存候補の小窓または通知が出ませんでした");
    assert.equal(Boolean(restartFallback), true);
    const restartListed = await evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, { type: "KV_PASSWORD_CAPTURE_LIST", sessionId: ${JSON.stringify(captureSessionId)} })`);
    assert.equal(restartListed?.candidates?.length, 1, "worker再起動後の保存候補を取得できませんでした");
    const restartOpened = await evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_PASSWORD_CAPTURE_OPEN", sessionId: captureSessionId,
      id: restartListed.candidates[0].id, origin: LOGIN_ORIGIN,
    })})`);
    assert.equal(restartOpened?.ok, true, JSON.stringify(restartOpened));
    const restartAck = await evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_PASSWORD_CAPTURE_ACK", sessionId: captureSessionId, ids: [restartListed.candidates[0].id],
    })})`);
    assert.equal(restartAck?.ok, true, JSON.stringify(restartAck));
    await evaluate(worker, `chrome.notifications.getAll().then(items => Promise.all(Object.keys(items).map(id => chrome.notifications.clear(id))))`);

    const dismissBanner = await submitAgain("二");
    await retry(async () => pressInPageUi(dismissBanner.page, `(() => { const button = document.querySelector('[data-action="dismiss"]'); if (!button || button.disabled) return false; button.click(); return true; })()`),
      "今回はしないを押せませんでした");
    await retry(async () => !(await targets(debugPort)).some(target => target.id === dismissBanner.target.id), "今回はしないで保存帯が閉じませんでした");
    const afterDismiss = await evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, { type: "KV_PASSWORD_CAPTURE_LIST", sessionId: ${JSON.stringify(captureSessionId)} })`);
    assert.equal(afterDismiss?.candidates?.length, 0, "今回はしないの後に保存候補が残りました");

    const neverBanner = await submitAgain("三");
    await retry(async () => pressInPageUi(neverBanner.page, `(() => { const button = document.querySelector('[data-action="never"]'); if (!button || button.disabled) return false; button.click(); return true; })()`),
      "このサイトでは聞かないを押せませんでした");
    await retry(async () => !(await targets(debugPort)).some(target => target.id === neverBanner.target.id), "このサイトでは聞かないで保存帯が閉じませんでした");
    assert.equal(await retry(async () => evaluate(worker, `(async () => {
      const stored = await chrome.storage.local.get("passwordCaptureOrigins");
      const scripts = await chrome.scripting.getRegisteredContentScripts({ ids: ["keyVaultPasswordCapture"] });
      return !stored.passwordCaptureOrigins?.includes(${JSON.stringify(LOGIN_ORIGIN)}) && scripts.length === 0;
    })()`), "このサイトでは聞かないの設定が反映されませんでした"), true);

    await evaluate(worker, `chrome.tabs.update(${loginTabId}, { active: true })`);
    await navigate(login, LOGIN_URL);
    await waitForInlineHost(LOGIN_URL);
    await evaluate(login, `document.querySelector("#user").focus()`);
    await typeText(login, `${username}-四`);
    await evaluate(login, `document.querySelector("#secret").focus()`);
    await typeText(login, secretValue);
    await pressEnter(login);
    await retry(async () => (await evaluate(login, "location.href")) === SUBMITTED_URL, "停止後の送信頁へ移りませんでした");
    await new Promise(resolve => setTimeout(resolve, 1600));
    assert.equal((await targets(debugPort)).some(target => target.url.includes("page-ui.html?mode=capture")), false,
      "このサイトでは聞かないの後にも保存帯が出ました");
    const afterNever = await evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, { type: "KV_PASSWORD_CAPTURE_LIST", sessionId: ${JSON.stringify(captureSessionId)} })`);
    assert.equal(afterNever?.candidates?.length, 0, "このサイトでは聞かないの後にも保存候補が増えました");

    process.stdout.write("INLINE_MENU_E2E_OK\n");
  } finally {
    for (const client of clients) client.close();
    if (chromium) await chromium.shutdown().catch(error => cleanupProblems.push(error.message));
    for (const server of servers.reverse()) await closeServer(server).catch(error => cleanupProblems.push(error.message));
    if (extensionPath) await rm(extensionPath, { recursive: true, force: true }).catch(error => cleanupProblems.push(error.message));
    for (const directory of temporaryDirectories) {
      await rm(directory, { recursive: true, force: true }).catch(error => cleanupProblems.push(error.message));
    }
  }
  if (cleanupProblems.length) throw new Error(cleanupProblems.join("; "));
}

await main();
