// A new-password field (sign-up / change) gets "create and fill a strong password" in the in-page menu
// (1Password's suggested password, Bitwarden's generator in the inline menu). The value is made inside the
// extension, written into every new-password field of the form, and queued at once as a save candidate, so an
// account is never left with a password nobody kept. A real browser, a real extension and real HTTPS pages;
// nothing is faked.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomUUID, X509Certificate } from "node:crypto";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer as httpsServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  attach, evaluate, extensionDirectory, launchChromium, makeCheckpoint, openTarget, pressEnter, retry, targets, typeText,
} from "./harness.mjs";

const step = makeCheckpoint("generate");

async function configureExtensionCopy(origin) {
  const directory = await mkdtemp(join(tmpdir(), "kv-generate-extension-"));
  await cp(extensionDirectory, directory, { recursive: true });
  const manifestPath = join(directory, "manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.host_permissions = [...new Set([...(manifest.host_permissions ?? []), `${origin}/*`])];
  await writeFile(manifestPath, JSON.stringify(manifest));
  return directory;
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

async function main() {
  const clients = [];
  const cleanup = [];
  let chromium;
  try {
    const tlsDirectory = await mkdtemp(join(tmpdir(), "kv-generate-tls-"));
    cleanup.push(() => rm(tlsDirectory, { recursive: true, force: true }));
    const tls = await createTlsMaterial(tlsDirectory);
    const pageDirectory = fileURLToPath(new URL("./pages/", import.meta.url));
    const pages = Object.fromEntries(await Promise.all([["/signup", "signup.html"], ["/unmarked-hugging-face", "generate-unmarked-hugging-face.html"],
      ["/unmarked-three-fields", "generate-unmarked-three-fields.html"], ["/unmarked-login", "generate-unmarked-login.html"],
      ["/submitted", "inline-submitted.html"], ["/vault", "inline-vault.html"]]
      .map(async ([path, name]) => [path, await readFile(join(pageDirectory, name), "utf8")])));
    const server = httpsServer({ cert: tls.cert, key: tls.key }, (request, response) => {
      if (request.method === "POST") request.resume();
      const content = pages[new URL(request.url, "https://localhost").pathname] ?? null;
      response.writeHead(content ? 200 : 404, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      response.end(content ?? "Not found");
    });
    await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
    cleanup.push(() => new Promise(resolve => server.close(resolve)));
    const origin = `https://localhost:${server.address().port}`;
    const signupUrl = `${origin}/signup`;
    const extensionPath = await configureExtensionCopy(origin);
    cleanup.push(() => rm(extensionPath, { recursive: true, force: true }));
    chromium = await launchChromium({ profilePrefix: "kv-generate-e2e-", clients, headless: true, extensionPath,
      certificateSpkiPins: [tls.spkiPin] });
    const { debugPort, extensionId, worker } = chromium;
    const app = await attach(await openTarget(debugPort, "about:blank"), clients, ["Page", "Runtime"]);
    const page = await attach(await openTarget(debugPort, "about:blank"), clients, ["Page", "Runtime"]);
    const navigate = async (client, url) => {
      await client.send("Page.navigate", { url });
      await retry(async () => (await evaluate(client, "document.readyState === 'complete' && location.href")) === url, `ページを開けませんでした: ${url}`);
    };
    const clickAt = async (client, selector) => {
      const point = await evaluate(client, `(() => { const rect = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 }; })()`);
      await client.send("Input.dispatchMouseEvent", { type: "mousePressed", x: point.x, y: point.y, button: "left", clickCount: 1 });
      await client.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: point.x, y: point.y, button: "left", clickCount: 1 });
    };
    const inlineFrame = async () => attach(await retry(async () => (await targets(debugPort)).find(target =>
      target.url.startsWith(`chrome-extension://${extensionId}/page-ui.html?mode=inline`)), "候補の一覧が出ませんでした"), clients, ["Runtime"]);
    const fields = () => evaluate(page, `({ user: document.querySelector("#user").value, fresh: document.querySelector("#new").value,
      confirm: document.querySelector("#confirm").value })`);
    const send = message => evaluate(app, `chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify(message)})`);

    // The vault app: an unlocked session and a capture session whose private key stays in the app page.
    await navigate(app, `${origin}/vault`);
    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({ appOrigin: origin, aiBrokerEnabled: false })} })`);
    const unrelated = { id: randomUUID(), title: "別のサイト", space: "personal", path: "個人 / 別のサイト", username: "someone",
      password: "別の合言葉", urls: ["https://example.invalid/login"], autoTypeRules: [], idpOrigins: [], extraFields: [],
      searchMetadata: { title: "別のサイト", aliases: [], purpose: "", hosts: ["example.invalid"] } };
    assert.equal((await send({ type: "KV_SYNC_SESSION", credentials: [unrelated], expiresAt: Date.now() + 300_000 }))?.ok, true);
    const vaultBinding = randomUUID().replaceAll("-", "").padEnd(43, "A").slice(0, 43);
    await evaluate(worker, `chrome.storage.local.set({ passwordCaptureVaultBinding: ${JSON.stringify(vaultBinding)} })`);
    const captureSessionId = randomUUID();
    const registered = await evaluate(app, `(async () => {
      window.__capturePair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey"]);
      const raw = new Uint8Array(await crypto.subtle.exportKey("raw", window.__capturePair.publicKey));
      const publicKey = btoa(String.fromCharCode(...raw)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
      return chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, { type: "KV_PASSWORD_CAPTURE_SESSION",
        id: ${JSON.stringify(captureSessionId)}, publicKey, vaultBinding: ${JSON.stringify(vaultBinding)}, expiresAt: Date.now() + 240_000 });
    })()`);
    assert.equal(registered?.ok, true, JSON.stringify(registered));
    const openCandidate = async id => {
      const opened = await send({ type: "KV_PASSWORD_CAPTURE_OPEN", sessionId: captureSessionId, id, origin });
      assert.equal(opened?.ok, true, JSON.stringify(opened));
      return evaluate(app, `(async () => {
        const envelope = ${JSON.stringify(opened.envelope)};
        const bytes = value => Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=")), c => c.charCodeAt(0));
        const peer = await crypto.subtle.importKey("raw", bytes(envelope.ephemeralPublicKey), { name: "ECDH", namedCurve: "P-256" }, false, []);
        const key = await crypto.subtle.deriveKey({ name: "ECDH", public: peer }, window.__capturePair.privateKey, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
        const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(envelope.iv), tagLength: 128,
          additionalData: new TextEncoder().encode("key-vault-password-capture:v1:${captureSessionId}:" + envelope.id) }, key, bytes(envelope.ciphertext));
        const candidate = JSON.parse(new TextDecoder().decode(plain));
        return { username: candidate.username, password: candidate.password, passwordKind: candidate.passwordKind };
      })()`);
    };
    const listed = async () => (await send({ type: "KV_PASSWORD_CAPTURE_LIST", sessionId: captureSessionId }))?.candidates ?? null;

    // 1. An unmarked Hugging Face-shaped pair is offered password generation.
    const unmarkedUrl = `${origin}/unmarked-hugging-face`;
    await navigate(page, unmarkedUrl);
    const unmarkedTabId = await evaluate(worker, `chrome.tabs.query({}).then(tabs => tabs.find(tab => tab.url === ${JSON.stringify(unmarkedUrl)})?.id ?? null)`);
    await evaluate(worker, `chrome.tabs.update(${unmarkedTabId}, { active: true })`);
    await retry(async () => evaluate(worker, `chrome.scripting.executeScript({ target: { tabId: ${unmarkedTabId}, frameIds: [0] },
      func: () => Boolean(globalThis.__keyVaultInlineMenuHostInstalled) }).then(([result]) => result?.result === true)`),
    "印なし頁に host が入りませんでした");
    await clickAt(page, "#new");
    const unmarkedMenu = await inlineFrame();
    await retry(async () => evaluate(unmarkedMenu, `Boolean(document.querySelector('[data-action="generate"]'))`),
      "Hugging Face 型の印なし二欄で作る操作が出ませんでした");

    // 2. A sign-in field is not offered a new password.
    await navigate(page, signupUrl);
    const signupTabId = await evaluate(worker, `chrome.tabs.query({}).then(tabs => tabs.find(tab => tab.url === ${JSON.stringify(signupUrl)})?.id ?? null)`);
    await evaluate(worker, `chrome.tabs.update(${signupTabId}, { active: true })`);
    await retry(async () => evaluate(worker, `chrome.scripting.executeScript({ target: { tabId: ${signupTabId}, frameIds: [0] },
      func: () => Boolean(globalThis.__keyVaultInlineMenuHostInstalled) }).then(([result]) => result?.result === true)`), "ページ内の host が入りませんでした");
    await clickAt(page, "#user");
    await new Promise(resolve => setTimeout(resolve, 800));
    assert.equal((await targets(debugPort)).some(target => target.url.includes("page-ui.html?mode=inline")), false,
      "新規登録の利用者名の欄に候補の一覧が出ました");
    await typeText(page, "新しい利用者");
    step("2 offer");
    // 2. The new-password field offers to make one. The site has not allowed saving yet, so the menu asks for that first.
    await clickAt(page, "#new");
    let menu = await inlineFrame();
    const offer = await retry(async () => evaluate(menu, `document.querySelector('[data-action="generate"]')?.textContent ?? null`), "作る操作が候補の一覧に出ませんでした");
    assert.match(offer, /強いパスワードを作って入れる/u);
    await clickAt(menu, '[data-action="generate"]');
    const consent = await retry(async () => evaluate(menu, `document.querySelector('[data-action="enable-capture"]')?.textContent ?? null`),
      "保存を許していないサイトで、先に許しを求めませんでした");
    assert.match(consent, /このサイトで保存を許して作る/u);
    assert.deepEqual(await fields(), { user: "新しい利用者", fresh: "", confirm: "" }, "許しの前に値が入りました");
    assert.deepEqual(await listed(), [], "許しの前に保存の候補ができました");
    step("2 consent shown");
    await clickAt(menu, '[data-action="enable-capture"]');
    step("2 consent clicked");
    const filled = await retry(async () => { const value = await fields(); return value.fresh ? value : null; }, "作った値が欄に入りませんでした");
    assert.equal(filled.fresh, filled.confirm, "確認の欄に同じ値が入りませんでした");
    assert.ok(filled.fresh.length >= 12 && filled.fresh.length <= 16, `規則外の長さです: ${filled.fresh.length}`);
    for (const pattern of [/[A-Z]/u, /[0-9]/u, /^[A-Za-z0-9@]+$/u]) assert.match(filled.fresh, pattern);
    // The menu never shows the value: once it is filled the menu closes itself (its frame is gone, so it cannot be read).
    await retry(async () => !(await targets(debugPort)).some(target => target.url.includes("page-ui.html?mode=inline")),
      "作った後に候補の一覧が閉じませんでした");

    step("3 queued");
    // 3. It is already a save candidate, before any submission, holding exactly that value.
    const queued = await retry(async () => { const rows = await listed(); return rows?.length === 1 ? rows : null; }, "作った値が保存の候補に入りませんでした");
    assert.deepEqual(await openCandidate(queued[0].id), { username: "新しい利用者", password: filled.fresh, passwordKind: "new" });

    step("4 second");
    // 4. A second press makes a new value and still leaves a single candidate (the old value is gone from the queue).
    await clickAt(page, "#new");
    menu = await inlineFrame();
    await retry(async () => evaluate(menu, `Boolean(document.querySelector('[data-action="generate"]'))`), "二度目の作る操作が出ませんでした");
    await clickAt(menu, '[data-action="generate"]');
    const second = await retry(async () => { const value = await fields(); return value.fresh && value.fresh !== filled.fresh ? value : null; }, "二度目の値が入りませんでした");
    assert.equal(second.fresh, second.confirm);
    const requeued = await retry(async () => { const rows = await listed(); return rows?.length === 1 ? rows : null; }, "二度目の後に保存の候補が 1 つになりませんでした");
    assert.equal((await openCandidate(requeued[0].id)).password, second.fresh);

    step("5 submit");
    // 5. Submitting the form saves the same value once: the submission joins the generated candidate.
    await evaluate(page, `document.querySelector("#confirm").focus()`);
    await pressEnter(page);
    await retry(async () => (await evaluate(page, "location.pathname")) === "/submitted", "送信後の頁へ移りませんでした");
    await retry(async () => (await targets(debugPort)).some(target => target.url.includes("page-ui.html?mode=capture")), "送信の後に保存の帯が出ませんでした");
    const after = await listed();
    assert.equal(after?.length, 1, `送信の後に保存の候補が ${after?.length} 件になりました`);
    assert.deepEqual(await openCandidate(after[0].id), { username: "新しい利用者", password: second.fresh, passwordKind: "new" });

    // 6. The generated value goes into both fields of the unmarked Hugging Face-shaped pair.
    await navigate(page, unmarkedUrl);
    await evaluate(worker, `chrome.tabs.update(${unmarkedTabId}, { active: true })`);
    await clickAt(page, "#new");
    menu = await inlineFrame();
    await clickAt(menu, '[data-action="generate"]');
    const unmarkedFilled = await retry(async () => evaluate(page, `(() => {
      const values = [document.querySelector("#new").value, document.querySelector("#confirm").value];
      return values[0] && values[0] === values[1] ? values : null;
    })()`), "Hugging Face 型の本欄と確認欄に同じ値が入りませんでした");
    assert.equal(unmarkedFilled[0], unmarkedFilled[1]);

    // 7. With three unmarked password fields, the current password stays untouched and the latter two get one value.
    const threeUrl = `${origin}/unmarked-three-fields`;
    await navigate(page, threeUrl);
    const threeTabId = await evaluate(worker, `chrome.tabs.query({}).then(tabs => tabs.find(tab => tab.url === ${JSON.stringify(threeUrl)})?.id ?? null)`);
    await evaluate(worker, `chrome.tabs.update(${threeTabId}, { active: true })`);
    await clickAt(page, "#new");
    menu = await inlineFrame();
    await retry(async () => evaluate(menu, `Boolean(document.querySelector('[data-action="generate"]'))`),
      "今・新・確認の印なし三欄で作る操作が出ませんでした");
    await clickAt(menu, '[data-action="generate"]');
    const threeFilled = await retry(async () => evaluate(page, `(() => {
      const values = ["#current", "#new", "#confirm"].map(selector => document.querySelector(selector).value);
      return values[1] && values[1] === values[2] ? values : null;
    })()`), "印なし三欄の新しい欄と確認欄に同じ値が入りませんでした");
    assert.equal(threeFilled[0], "", "現在のパスワード欄にも作った値が入りました");

    // 8. One unmarked login password remains a login field and never offers generation.
    const loginUrl = `${origin}/unmarked-login`;
    await navigate(page, loginUrl);
    const loginTabId = await evaluate(worker, `chrome.tabs.query({}).then(tabs => tabs.find(tab => tab.url === ${JSON.stringify(loginUrl)})?.id ?? null)`);
    await evaluate(worker, `chrome.tabs.update(${loginTabId}, { active: true })`);
    await clickAt(page, "#password");
    await new Promise(resolve => setTimeout(resolve, 800));
    const loginMenuTarget = (await targets(debugPort)).find(target => target.url.startsWith(`chrome-extension://${extensionId}/page-ui.html?mode=inline`));
    if (loginMenuTarget) {
      const loginMenu = await attach(loginMenuTarget, clients, ["Runtime"]);
      assert.equal(await evaluate(loginMenu, `Boolean(document.querySelector('[data-action="generate"]'))`), false,
        "印なしログイン一欄に作る操作が出ました");
    }
    process.stdout.write("GENERATE_PASSWORD_E2E_OK\n");
  } finally {
    for (const client of clients) client.close();
    if (chromium) await chromium.shutdown();
    for (const step of cleanup.reverse()) await step().catch(() => undefined);
  }
}

await main();
