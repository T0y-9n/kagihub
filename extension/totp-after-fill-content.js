// Page side of "TOTP after fill" (see totp-after-fill.js). Declared for HTTPS top documents only.
// After the extension filled a login whose vault item has a TOTP, the worker remembers that fill for a few
// minutes. On the same origin this script:
//  - offers message("totpInsert", ...) ("insert the code") next to a one-time-code input; the code goes in
//    only when the person clicks it.
//    Nothing is ever submitted, clicked or key-pressed (extension/boundary.node-test.mjs keeps that inside
//    Auto-Type).
//  - when the person turned on "copy after fill", copies the code once and empties the clipboard after
//    30 seconds (same rule as the app's browser clipboard: compare when the clipboard is readable, otherwise
//    empty it anyway).
(() => {
  const TEXT_TYPES = ["text", "tel", "number", "password", "search"];

  // English in browsers that are not Japanese (_locales/); the Japanese text is what remains without chrome.i18n.
  const message = (name, japanese) => globalThis.chrome?.i18n?.getMessage?.(name) || japanese;
  const OTP_WORDS = /(?:one.?time|(?<![a-z])t?otp|2fa|two.?factor|(?<![a-z])mfa|multi.?factor|verification.?code|verify.?code|security.?code|auth(?:entication|enticator)?.?code|passcode|ワンタイム|確認コード|認証コード|セキュリティコード)/iu;
  const NOT_OTP = /(?:post(?:al)?|zip|promo|coupon|voucher|gift|country|area.?code|invit|referr|discount|郵便|クーポン|招待|紹介)/iu;
  const CODE_SHAPE = /^(?:[0-9]{6,8}|[23456789BCDFGHJKMNPQRTVWXY]{5})$/u;

  /** Decides from attribute text only (never the value) whether an input asks for a one-time code. */
  function isOneTimeCodeField(field) {
    if (!field || field.tag !== "input" || !field.visible || field.disabled || field.readOnly) return false;
    const type = String(field.type || "text").toLowerCase();
    if (!TEXT_TYPES.includes(type)) return false;
    // A box shorter than any code is one digit of a split code: a whole code must not be pushed into it.
    if (Number.isInteger(field.maxLength) && field.maxLength > 0 && field.maxLength < 5) return false;
    if (String(field.autocomplete || "").toLowerCase().split(/\s+/u).includes("one-time-code")) return true;
    const text = [field.name, field.id, field.ariaLabel, field.placeholder, field.labelText].join(" ");
    if (NOT_OTP.test(text)) return false;
    if (OTP_WORDS.test(text)) return true;
    // A bare "code" box counts only when it is shaped like a short numeric code.
    const shortNumeric = type === "tel" || type === "number" || String(field.inputMode).toLowerCase() === "numeric" ||
      (Number.isInteger(field.maxLength) && field.maxLength >= 5 && field.maxLength <= 8);
    return /(?:^|[^a-z])code(?:$|[^a-z])|コード/iu.test(text) && shortNumeric;
  }

  function isInsertableCode(value) {
    return typeof value === "string" && CODE_SHAPE.test(value);
  }

  globalThis.KeyVaultTotpAfterFillContent = { isOneTimeCodeField, isInsertableCode };
  if (!globalThis.chrome?.runtime?.sendMessage || !globalThis.document || !globalThis.window || !(window.top === globalThis.window)) return;
  if (globalThis.__keyVaultTotpAfterFillStarted) return;
  globalThis.__keyVaultTotpAfterFillStarted = true;

  const HOST_ID = "key-vault-totp-after-fill";
  let observer = null;
  let observeTimer = 0;
  let offerHost = null;
  let offeredField = null;
  let copying = false;
  let clearScheduled = false;
  let copiedAt = 0;
  let pageCopiedSince = false;

  function describe(element) {
    const rect = element.getBoundingClientRect();
    const style = getComputedStyle(element);
    const labelText = element.labels ? [...element.labels].map((label) => label.textContent ?? "").join(" ").slice(0, 200) : "";
    return {
      tag: element.tagName.toLowerCase(), type: (element.getAttribute("type") || "text").toLowerCase(),
      autocomplete: element.getAttribute("autocomplete") || "", name: element.name || "", id: element.id || "",
      ariaLabel: element.getAttribute("aria-label") || "", placeholder: element.placeholder || "", labelText,
      inputMode: element.inputMode || element.getAttribute("inputmode") || "", maxLength: element.maxLength,
      visible: rect.width > 0 && rect.height > 0 && style.visibility !== "hidden" && style.display !== "none",
      disabled: element.disabled, readOnly: element.readOnly,
    };
  }

  function findCodeField() {
    const fields = [...document.querySelectorAll("input")].filter((element) => isOneTimeCodeField(describe(element)));
    return fields.find((element) => element === document.activeElement) ?? fields[0] ?? null;
  }

  function setNativeValue(element, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    if (setter) setter.call(element, value); else element.value = value;
    element.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    element.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  }

  function removeOffer() {
    offerHost?.remove();
    offerHost = null;
    offeredField = null;
  }

  function showMessage(text) {
    if (!offerHost) return;
    const root = offerHost.__keyVaultRoot;
    root.querySelector("p").textContent = text;
    root.querySelector("button[data-role=insert]").hidden = true;
  }

  async function insertCode(event) {
    // Only the person's own click inserts the code; a click the page synthesises is ignored.
    if (!event.isTrusted) return;
    const field = offeredField;
    if (!field?.isConnected || !isOneTimeCodeField(describe(field))) { removeOffer(); return; }
    const answer = await chrome.runtime.sendMessage({ type: "KV_TOTP_AFTER_FILL_CODE", purpose: "insert" }).catch(() => null);
    if (!isInsertableCode(answer?.code)) { showMessage(message("totpFailed", "確認コードを作れませんでした。鍵ハブが開いているか確かめてください。")); return; }
    setNativeValue(field, answer.code);
    field.focus();
    showMessage(message("totpInserted", "確認コードを入れました。送信はご自身で行ってください。"));
    setTimeout(removeOffer, 4000);
  }

  function showOffer(field) {
    if (offerHost?.isConnected && offeredField === field) return;
    removeOffer();
    const host = document.createElement("div");
    host.id = HOST_ID;
    const root = host.attachShadow({ mode: "closed" });
    host.__keyVaultRoot = root;
    const style = document.createElement("style");
    style.textContent = ":host{all:initial}div{position:fixed;top:12px;right:12px;z-index:2147483647;max-width:320px;padding:10px 12px;" +
      "border:1px solid #2f6f4f;border-radius:8px;background:#f4fbf7;color:#1b3a2a;font:14px/1.5 system-ui,sans-serif;box-shadow:0 2px 8px rgba(0,0,0,.2)}" +
      "p{margin:0 0 8px}button{font:inherit;margin-right:6px;padding:4px 10px;border-radius:6px;border:1px solid #2f6f4f;background:#fff;cursor:pointer}" +
      "button[data-role=insert]{background:#2f6f4f;color:#fff}";
    const box = document.createElement("div");
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-label", message("totpLabel", "鍵ハブ確認コード"));
    const text = document.createElement("p");
    text.textContent = message("totpOffer", "鍵ハブ: さきほど入れたログインの確認コードを入れられます。");
    const insert = document.createElement("button");
    insert.type = "button";
    insert.dataset.role = "insert";
    insert.textContent = message("totpInsert", "確認コードを入れる");
    insert.addEventListener("click", (event) => void insertCode(event));
    const close = document.createElement("button");
    close.type = "button";
    close.textContent = message("close", "閉じる");
    close.addEventListener("click", (event) => { if (event.isTrusted) removeOffer(); });
    box.append(text, insert, close);
    root.append(style, box);
    document.documentElement.append(host);
    offerHost = host;
    offeredField = field;
  }

  async function clearClipboard(code) {
    clearScheduled = false;
    // Something the person copied on this page after us is left alone.
    if (pageCopiedSince) { await chrome.runtime.sendMessage({ type: "KV_TOTP_AFTER_FILL_CLEARED" }).catch(() => undefined); return; }
    let current = null;
    try {
      const permission = await navigator.permissions.query({ name: "clipboard-read" });
      if (permission.state === "granted") current = await navigator.clipboard.readText();
    } catch { current = null; }
    if (current !== null && code !== null && current !== code) {
      await chrome.runtime.sendMessage({ type: "KV_TOTP_AFTER_FILL_CLEARED" }).catch(() => undefined);
      return;
    }
    if (!document.hasFocus()) {
      // The clipboard can be written only from a focused document: finish as soon as the page is focused again.
      clearScheduled = true;
      window.addEventListener("focus", () => void clearClipboard(code), { once: true });
      return;
    }
    try { await navigator.clipboard.writeText(""); } catch { /* nothing more can be done from the page */ }
    await chrome.runtime.sendMessage({ type: "KV_TOTP_AFTER_FILL_CLEARED" }).catch(() => undefined);
  }

  function scheduleClear(clearAt, code) {
    if (clearScheduled || typeof clearAt !== "number") return;
    clearScheduled = true;
    setTimeout(() => void clearClipboard(code), Math.max(0, clearAt - Date.now()));
  }

  async function copyCode() {
    if (copying) return;
    if (!document.hasFocus()) { window.addEventListener("focus", () => void copyCode(), { once: true }); return; }
    copying = true;
    try {
      const answer = await chrome.runtime.sendMessage({ type: "KV_TOTP_AFTER_FILL_CODE", purpose: "copy" }).catch(() => null);
      if (!isInsertableCode(answer?.code)) return;
      copiedAt = Date.now();
      pageCopiedSince = false;
      await navigator.clipboard.writeText(answer.code).catch(() => undefined);
      scheduleClear(answer.clearAt, answer.code);
    } finally {
      copying = false;
    }
  }

  async function refresh() {
    const status = await chrome.runtime.sendMessage({ type: "KV_TOTP_AFTER_FILL_STATUS" }).catch(() => null);
    if (!status) { removeOffer(); observer?.disconnect(); observer = null; return; }
    // A code copied by an earlier page of this login is still due to be cleared; its value is not known here.
    if (typeof status.clearAt === "number") scheduleClear(status.clearAt, null);
    if (status.copy) await copyCode();
    const field = findCodeField();
    if (field) showOffer(field); else removeOffer();
    if (!observer && typeof status.expiresAt === "number") {
      observer = new MutationObserver(() => {
        if (observeTimer) return;
        observeTimer = setTimeout(() => { observeTimer = 0; const next = findCodeField(); if (next) showOffer(next); }, 300);
      });
      observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["type", "hidden", "style", "class", "autocomplete"] });
      setTimeout(() => { observer?.disconnect(); observer = null; removeOffer(); }, Math.max(0, status.expiresAt - Date.now()));
    }
  }

  document.addEventListener("copy", (event) => { if (event.isTrusted && copiedAt) pageCopiedSince = true; }, true);
  document.addEventListener("cut", (event) => { if (event.isTrusted && copiedAt) pageCopiedSince = true; }, true);
  chrome.runtime.onMessage.addListener((request) => {
    if (request?.type === "KV_TOTP_AFTER_FILL_READY") void refresh();
    return false;
  });
  void refresh();
})();
