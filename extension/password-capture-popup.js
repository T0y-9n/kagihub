import { t } from "./i18n.js";

const status = document.querySelector("#password-capture-status");
const toggle = document.querySelector("#password-capture-toggle");
const pending = document.querySelector("#password-capture-pending");
const openVault = document.querySelector("#password-capture-open-vault");
const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

function pageOrigin() {
  if (!tab?.id || typeof tab.url !== "string") return null;
  try {
    const url = new URL(tab.url);
    return url.protocol === "https:" && !url.username && !url.password ? url.origin : null;
  } catch {
    return null;
  }
}

async function refresh(message = "") {
  const origin = pageOrigin();
  if (!origin) {
    status.textContent = t("ブラウザの保護ページ、拡張の画面、ローカルファイルは対象外です。保存候補を使う場合はHTTPSのサイトを開いてください。鍵ハブには手動でも登録できます。");
    toggle.disabled = true;
    return;
  }
  const result = await chrome.runtime.sendMessage({ type: "KV_PASSWORD_CAPTURE_STATUS", tabId: tab.id, origin }).catch(() => null);
  if (result?.ok !== true) {
    status.textContent = t("このサイトの設定を確認できませんでした。");
    toggle.disabled = true;
    return;
  }
  toggle.disabled = false;
  toggle.textContent = result.enabled ? t("このサイトの確認を停止") : t("このサイトを許可");
  status.textContent = message || (result.enabled
    ? t("このサイトのログインフォーム送信後、解錠中の鍵ハブで保存候補を確認します。")
    : t("対象: {origin}。許可したサイトのログイン欄だけを確認します。", { origin }));
}

async function refreshPending() {
  const result = await chrome.runtime.sendMessage({ type: "KV_PASSWORD_CAPTURE_PENDING_STATUS" }).catch(() => null);
  if (result?.ok !== true || !Number.isSafeInteger(result.count) || result.count < 0) {
    pending.hidden = false;
    openVault.hidden = true;
    pending.textContent = t("保存候補の件数を確認できませんでした。拡張のポップアップを開き直してください。");
    return;
  }
  const count = result.count;
  pending.hidden = count === 0;
  openVault.hidden = count === 0 || result?.appConfigured !== true;
  const nextStep = result.appConfigured ? t("鍵ハブを開いて確認してください。") : t("「接続設定」で鍵ハブの接続先を設定してください。");
  pending.textContent = count ? t("金庫への保存を確認できていない候補が{count}件あります。{nextStep}", { count, nextStep }) : "";
  if (Number.isSafeInteger(tab?.id) && Array.isArray(result.candidateIds)) {
    await chrome.runtime.sendMessage({
      type: "KV_PASSWORD_CAPTURE_NOTICE_SEEN", tabId: tab.id, candidateIds: result.candidateIds,
    }).catch(() => undefined);
  }
}

toggle.addEventListener("click", async () => {
  const origin = pageOrigin();
  if (!origin || !tab?.id) return;
  toggle.disabled = true;
  const current = await chrome.runtime.sendMessage({ type: "KV_PASSWORD_CAPTURE_STATUS", tabId: tab.id, origin }).catch(() => null);
  if (!current?.ok) { await refresh(t("設定を確認できませんでした。")); return; }
  if (!current.enabled) {
    const allowed = await chrome.permissions.request({ origins: [`${origin}/*`] }).catch(() => false);
    if (!allowed) { await refresh(t("サイトの閲覧許可がないため捕捉しません。鍵ハブを開き、項目を手動で登録してください。")); return; }
  }
  const result = await chrome.runtime.sendMessage({
    type: "KV_PASSWORD_CAPTURE_ENABLE",
    tabId: tab.id,
    origin,
    enabled: !current.enabled,
  }).catch(() => null);
  await refresh(result?.ok ? (result.enabled ? t("このサイトだけ候補確認を有効にしました。") : t("このサイトの候補確認を停止しました。")) : t("サイトの設定を変更できませんでした。"));
});

openVault.addEventListener("click", async () => {
  openVault.disabled = true;
  const result = await chrome.runtime.sendMessage({ type: "KV_PASSWORD_CAPTURE_OPEN_VAULT" }).catch(() => null);
  openVault.disabled = false;
  if (result?.ok !== true) pending.textContent = t("鍵ハブを開けません。接続設定を確認してください。");
});

void refresh();
void refreshPending();
