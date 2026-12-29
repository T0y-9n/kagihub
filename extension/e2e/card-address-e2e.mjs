import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  attach, ensureTargetClosed, evaluate, launchChromium, openAutoTypeFallbackPopup, openTarget, popupUrl, retry, targets,
} from "./harness.mjs";

const APP_ORIGIN = "https://card-address-e2e.test";
const APP_URL = `${APP_ORIGIN}/app`;
const PAYMENT_URL = `${APP_ORIGIN}/payment`;
const COMBINED_URL = `${APP_ORIGIN}/combined`;
const ADDRESS_URL = `${APP_ORIGIN}/address`;
const SAME_FRAME_URL = `${APP_ORIGIN}/same-frame`;
const SAME_FRAME_FORM_URL = `${APP_ORIGIN}/same-frame-form`;
const OTHER_ORIGIN = "https://card-frame-other.test";
const CROSS_FRAME_URL = `${APP_ORIGIN}/cross-frame`;
const CROSS_FRAME_FORM_URL = `${OTHER_ORIGIN}/payment`;
const PUBLIC_HTTP_URL = "http://card-address-public.test/payment";

const cardNumber = `4${"1".repeat(15)}`;
const phone = ["090", "1234", "5678"].join("-");
const email = ["person", "example.test"].join("@");
const encoder = new TextEncoder();

const b64url = (bytes) => Buffer.from(bytes).toString("base64url");
async function sealUseOnlyCard(publicKeyBase64url, ids, allowedOrigins) {
  const recipient = await crypto.subtle.importKey("raw", Buffer.from(publicKeyBase64url, "base64url"), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const sender = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: recipient }, sender.privateKey, 256);
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const hkdf = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
  const wrap = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: encoder.encode("key-vault-use-only-v1") }, hkdf, 256);
  const aes = await crypto.subtle.importKey("raw", wrap, "AES-GCM", false, ["encrypt"]);
  const aad = encoder.encode(JSON.stringify([1, ids.shareId, ids.entryRef, ids.deviceId, ids.fillKeyId, 1, allowedOrigins]));
  const body = encoder.encode(JSON.stringify({ fields: card("sealed-card").fields, macro_id: null }));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, aes, body));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", ciphertext));
  return {
    schema_version: 1, share_id: ids.shareId, entry_ref: ids.entryRef, recipient_device_id: ids.deviceId,
    device_fill_key_id: ids.fillKeyId, capsule_revision: 1, algorithm: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
    sender_public_key: b64url(await crypto.subtle.exportKey("raw", sender.publicKey)), salt: b64url(salt), nonce: b64url(nonce),
    ciphertext: b64url(ciphertext), ciphertext_sha256: [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join(""),
  };
}

const card = (id, includeSecurityCode = true) => ({
  id,
  title: `試験カード ${id}`,
  space: "personal",
  path: `個人 / ${id}`,
  kind: "card",
  fields: [
    { purpose: "card-holder", label: "名義", value: "TARO YAMADA" },
    { purpose: "card-number", label: "カード番号", value: cardNumber },
    { purpose: "card-expiry", label: "有効期限", value: "03/2099" },
    ...(includeSecurityCode ? [{ purpose: "card-cvc", label: "セキュリティコード", value: "123" }] : []),
  ],
});

const identity = {
  id: "identity-e2e",
  title: "試験用の身元",
  space: "personal",
  path: "個人 / 試験用の身元",
  kind: "identity",
  fields: [
    { purpose: "id-name", label: "氏名", value: "山田 太郎" },
    { purpose: "text", label: "姓", value: "山田" },
    { purpose: "text", label: "名", value: "太郎" },
    { purpose: "text", label: "郵便番号", value: "100-0001" },
    { purpose: "text", label: "都道府県", value: "東京都" },
    { purpose: "text", label: "市区町村", value: "千代田区" },
    { purpose: "text", label: "番地", value: "千代田1-1" },
    { purpose: "text", label: "建物名", value: "試験ビル" },
    { purpose: "text", label: "電話", value: phone },
    { purpose: "email", label: "メール", value: email },
    { purpose: "text", label: "会社", value: "試験会社" },
  ],
};

const appHtml = "<!doctype html><html><body><h1>KagiHub test app</h1></body></html>";
const paymentHtml = `<!doctype html><html><body><form>
  <input id="holder" autocomplete="cc-name"><input id="number" autocomplete="cc-number">
  <select id="month" autocomplete="cc-exp-month"><option value="">月</option><option value="03">3月</option></select>
  <select id="year" autocomplete="cc-exp-year"><option value="">年</option><option value="2099">2099年</option></select>
  <input id="cvc" autocomplete="cc-csc">
</form></body></html>`;
const combinedHtml = `<!doctype html><html><body><form>
  <label>カード番号<input id="jp-number"></label>
  <label>カード名義<input id="jp-holder"></label>
  <label>有効期限<input id="jp-expiry" placeholder="MM/YY" maxlength="5"></label>
</form></body></html>`;
const addressHtml = `<!doctype html><html><body><form>
  <label>氏名<input id="full-name"></label><input id="given" autocomplete="given-name"><input id="family" autocomplete="family-name">
  <label>郵便番号<input id="postal"></label>
  <label>都道府県<select id="prefecture"><option value="">選択</option><option value="13">東京都</option></select></label>
  <label>市区町村<input id="city"></label><label>番地<input id="line1"></label><label>建物名<input id="line2"></label>
  <input id="phone" autocomplete="tel"><input id="mail" autocomplete="email"><input id="organization" autocomplete="organization">
</form></body></html>`;
const sameFrameHtml = `<!doctype html><html><body><iframe id="payment-frame" src="${SAME_FRAME_FORM_URL}"></iframe></body></html>`;
const crossFrameHtml = `<!doctype html><html><body><iframe id="payment-frame" title="カード支払い" src="${CROSS_FRAME_FORM_URL}"></iframe><script>window.__crossFrameNumber=null;addEventListener("message",event=>{if(event.origin==="${OTHER_ORIGIN}"&&event.data?.type==="CARD_VALUE")window.__crossFrameNumber=event.data.value})</script></body></html>`;
const crossFramePaymentHtml = `${paymentHtml}<script>addEventListener("message",event=>{if(event.data?.type==="READ_CARD_VALUE")parent.postMessage({type:"CARD_VALUE",value:document.querySelector("#number").value},"${APP_ORIGIN}")})</script>`;

async function main() {
  const clients = [];
  let chromium;
  const cleanupProblems = [];
  try {
    chromium = await launchChromium({ profilePrefix: "key-vault-card-address-e2e-", clients, headless: true });
    const { debugPort, extensionId, worker, executable } = chromium;
    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({ appOrigin: APP_ORIGIN, aiBrokerEnabled: false })} })`);

    const target = await openTarget(debugPort, "about:blank");
    const page = await attach(target, clients, ["Page", "Runtime"]);
    await page.send("Fetch.enable", { patterns: [APP_ORIGIN, OTHER_ORIGIN, "http://card-address-public.test"].map((origin) => ({ urlPattern: `${origin}/*`, requestStage: "Request" })) });
    page.on("Fetch.requestPaused", (event) => {
      const url = event.request.url;
      const html = url === CROSS_FRAME_FORM_URL ? crossFramePaymentHtml
        : url === PAYMENT_URL || url === SAME_FRAME_FORM_URL ? paymentHtml
        : url === COMBINED_URL ? combinedHtml
          : url === ADDRESS_URL ? addressHtml
            : url === SAME_FRAME_URL ? sameFrameHtml
              : url === CROSS_FRAME_URL ? crossFrameHtml
                : url === PUBLIC_HTTP_URL ? paymentHtml : appHtml;
      void page.send("Fetch.fulfillRequest", {
        requestId: event.requestId,
        responseCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "text/html; charset=utf-8" }],
        body: Buffer.from(html).toString("base64"),
      });
    });

    const navigate = async (url) => {
      await page.send("Page.navigate", { url });
      await retry(async () => (await evaluate(page, "location.href")) === url, `ページを開けませんでした: ${url}`);
    };
    const sync = async (fillItems) => {
      await navigate(APP_URL);
      const response = await evaluate(page, `new Promise((resolve) => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
        type: "KV_SYNC_SESSION", credentials: [], fillItems, expiresAt: Date.now() + 300_000,
      })}, resolve))`);
      assert.equal(response?.ok, true, `拡張が項目を受理しませんでした: ${JSON.stringify(response)}`);
    };
    const openPopup = async () => {
      const popupTarget = await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker);
      const activeTab = await evaluate(worker, `chrome.tabs.query({ active: true, currentWindow: true }).then(([tab]) => ({ id: tab?.id ?? null, url: tab?.url ?? null }))`);
      return { popupTarget, popup: await attach(popupTarget, clients, ["Page", "Runtime"]), activeTab };
    };
    const clickItem = async (popup, id) => retry(
      async () => evaluate(popup, `(() => { const button = document.querySelector('[data-fill-item-id="${id}"]'); if (!button) return false; button.click(); return true; })()`),
      `小窓に ${id} が出ませんでした`,
    );

    await sync([card("card-split")]);
    await navigate(PAYMENT_URL);
    const splitPopup = await openPopup();
    assert.equal(splitPopup.activeTab.url, PAYMENT_URL, `支払い頁が小窓の対象になっていません: ${JSON.stringify(splitPopup.activeTab)}`);
    await clickItem(splitPopup.popup, "card-split").catch(async (error) => {
      const openPopups = (await targets(debugPort)).filter((item) => item.url === popupUrl(extensionId)).map((item) => item.id);
      const session = await evaluate(worker, `chrome.storage.session.get("unlockedVaultSession").then(({ unlockedVaultSession }) => ({ fillItems: unlockedVaultSession?.fillItems?.map((item) => item.id) ?? [], expiresAt: unlockedVaultSession?.expiresAt ?? null }))`).catch(() => ({ workerClosed: true }));
      const pageState = await evaluate(page, `({ url: location.href, readyState: document.readyState, number: document.querySelector("#number")?.value ?? null })`).catch(() => ({ pageClosed: true }));
      throw new Error(`${error.message}; popupStillOpen=${openPopups.includes(splitPopup.popupTarget.id)}; session=${JSON.stringify(session)}; page=${JSON.stringify(pageState)}`);
    });
    const firstCardFill = await retry(async () => {
      const state = await evaluate(page, `({holder:document.querySelector("#holder").value,number:document.querySelector("#number").value,month:document.querySelector("#month").value,year:document.querySelector("#year").value,cvc:document.querySelector("#cvc").value})`);
      return state.number === cardNumber ? state : null;
    }, "カードの安全コード以外が入りませんでした");
    assert.deepEqual(firstCardFill, { holder: "TARO YAMADA", number: cardNumber, month: "03", year: "2099", cvc: "" });
    assert.deepEqual(await evaluate(worker, `chrome.storage.session.get("unlockedVaultSession").then(({ unlockedVaultSession }) => unlockedVaultSession.fillItems[0].fields.map((field) => field.purpose))`), ["card-cvc"]);
    await retry(async () => evaluate(splitPopup.popup, `Boolean(document.querySelector(".card-security-code"))`), "安全コードの二度目のボタンが出ませんでした");
    await evaluate(splitPopup.popup, `document.querySelector(".card-security-code").click()`);
    await retry(async () => (await evaluate(page, `document.querySelector("#cvc").value`)) === "123", "二度目の押下で安全コードが入りませんでした");
    assert.deepEqual(await evaluate(worker, `chrome.storage.session.get("unlockedVaultSession").then(({ unlockedVaultSession }) => unlockedVaultSession.fillItems)`), []);
    await ensureTargetClosed(debugPort, splitPopup.popupTarget.id);

    await sync([card("card-combined", false)]);
    await navigate(COMBINED_URL);
    const combinedPopup = await openPopup();
    await clickItem(combinedPopup.popup, "card-combined");
    await retry(async () => (await evaluate(page, `document.querySelector("#jp-expiry").value`)) === "03/99", "日本語ラベルのMM/YY欄に入りませんでした");
    assert.deepEqual(await evaluate(page, `({holder:document.querySelector("#jp-holder").value,number:document.querySelector("#jp-number").value})`), { holder: "TARO YAMADA", number: cardNumber });
    await ensureTargetClosed(debugPort, combinedPopup.popupTarget.id);

    await sync([identity]);
    await navigate(ADDRESS_URL);
    const addressPopup = await openPopup();
    await clickItem(addressPopup.popup, identity.id);
    const address = await retry(async () => {
      const state = await evaluate(page, `({full:document.querySelector("#full-name").value,given:document.querySelector("#given").value,family:document.querySelector("#family").value,postal:document.querySelector("#postal").value,prefecture:document.querySelector("#prefecture").value,city:document.querySelector("#city").value,line1:document.querySelector("#line1").value,line2:document.querySelector("#line2").value,phone:document.querySelector("#phone").value,email:document.querySelector("#mail").value,organization:document.querySelector("#organization").value})`);
      return state.postal ? state : null;
    }, "住所と身元の欄に入りませんでした");
    assert.deepEqual(address, { full: "山田 太郎", given: "太郎", family: "山田", postal: "100-0001", prefecture: "13", city: "千代田区", line1: "千代田1-1", line2: "試験ビル", phone, email, organization: "試験会社" });
    await ensureTargetClosed(debugPort, addressPopup.popupTarget.id);

    await sync([card("card-frame", false)]);
    await navigate(SAME_FRAME_URL);
    await retry(async () => evaluate(page, `document.querySelector("iframe")?.contentDocument?.readyState === "complete"`), "同一originの支払いiframeが読み込まれませんでした");
    const samePopup = await openPopup();
    await clickItem(samePopup.popup, "card-frame");
    await retry(async () => evaluate(page, `document.querySelector("iframe").contentDocument.querySelector("#number").value === ${JSON.stringify(cardNumber)}`), "同一originのiframeに入りませんでした");
    await ensureTargetClosed(debugPort, samePopup.popupTarget.id);

    await sync([]);
    await navigate(APP_URL);
    const fillKey = await evaluate(page, `new Promise((resolve) => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, { type: "KV_USE_ONLY_FILL_KEY_PUBLIC" }, resolve))`);
    assert.equal(fillKey?.ok, true);
    const ids = { shareId: randomUUID(), entryRef: randomUUID(), deviceId: randomUUID(), fillKeyId: fillKey.device_fill_key_id };
    const allowedOrigins = [APP_ORIGIN];
    const capsule = await sealUseOnlyCard(fillKey.public_key_base64url, ids, allowedOrigins);
    const catalogResult = await evaluate(page, `new Promise((resolve) => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_USE_ONLY_CATALOG",
      catalog: [{ catalog: { share_id: ids.shareId, entry_ref: ids.entryRef, display_title: "共有カード", category_path: "共有 / カード", allowed_origins: allowedOrigins, usable: true }, revision: 1, capsule }],
    })}, resolve))`);
    assert.equal(catalogResult?.ok, true);
    await navigate(PAYMENT_URL);
    const sealedPopup = await openPopup();
    await retry(async () => evaluate(sealedPopup.popup, `Boolean(document.querySelector(".candidate.use-only"))`), "自動入力専用のカードが小窓に出ませんでした");
    await evaluate(sealedPopup.popup, `document.querySelector(".candidate.use-only").click()`);
    await retry(async () => (await evaluate(page, `document.querySelector("#number").value`)) === cardNumber, "自動入力専用のカード番号が入りませんでした");
    assert.equal(await evaluate(page, `document.querySelector("#cvc").value`), "");
    await retry(async () => evaluate(sealedPopup.popup, `Boolean(document.querySelector(".card-security-code"))`), "自動入力専用カードの安全コード確認が出ませんでした");
    await evaluate(sealedPopup.popup, `document.querySelector(".card-security-code").click()`);
    await retry(async () => (await evaluate(page, `document.querySelector("#cvc").value`)) === "123", "自動入力専用カードの安全コードが入りませんでした");
    assert.equal(await evaluate(worker, `chrome.storage.session.get(null).then((stored) => JSON.stringify(stored).includes(${JSON.stringify(cardNumber)}))`), false);
    await ensureTargetClosed(debugPort, sealedPopup.popupTarget.id);

    await sync([card("card-cross", false)]);
    await navigate(CROSS_FRAME_URL);
    const crossPopup = await openPopup();
    await clickItem(crossPopup.popup, "card-cross");
    const crossMessage = await retry(async () => evaluate(crossPopup.popup, `document.querySelector("#status").textContent.includes("別origin") ? document.querySelector("#status").textContent : null`), "別origin iframeの拒否理由が出ませんでした");
    assert.match(crossMessage, /入力しません/u);
    await evaluate(page, `document.querySelector("iframe").contentWindow.postMessage({ type: "READ_CARD_VALUE" }, ${JSON.stringify(OTHER_ORIGIN)})`);
    await retry(async () => (await evaluate(page, `window.__crossFrameNumber`)) === "", "別origin iframeのカード欄が空か確かめられませんでした");
    await ensureTargetClosed(debugPort, crossPopup.popupTarget.id);

    await sync([card("card-http", false)]);
    await navigate(PUBLIC_HTTP_URL);
    const httpPopup = await openPopup();
    assert.match(await retry(async () => evaluate(httpPopup.popup, `document.querySelector("#status").textContent.includes("公開HTTP") ? document.querySelector("#status").textContent : null`), "HTTP拒否の表示が出ませんでした"), /公開HTTPページには入力しません/u);
    assert.equal(await evaluate(page, `document.querySelector("#number").value`), "");
    await ensureTargetClosed(debugPort, httpPopup.popupTarget.id);

    process.stdout.write(`CARD_ADDRESS_E2E_OK ${executable}\n`);
  } finally {
    for (const client of clients) client.close();
    if (chromium) await chromium.shutdown().catch((error) => cleanupProblems.push(error.message));
  }
  if (cleanupProblems.length > 0) throw new Error(cleanupProblems.join("; "));
}

await main();
