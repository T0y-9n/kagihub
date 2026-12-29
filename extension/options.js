import { DEFAULT_BROKER_URL, appOriginToSave, brokerSwitchAfterSave, isValidIntegrationToken, normalizeAppOrigin, normalizeLoopbackBrokerUrl } from "./security.js";
import { TOTP_AFTER_FILL_SETTINGS_STORE, normalizeTotpAfterFillSettings } from "./totp-after-fill.js";
import { t, translatePage } from "./i18n.js";
import { errorMessage } from "./errors.js";
import { readableCode } from "./desktop-trust.js";

translatePage();

const SETTINGS_KEY = "keyVaultSettings";
const input = document.querySelector("#app-origin");
const aiEnabled = document.querySelector("#ai-enabled");
const brokerUrl = document.querySelector("#broker-url");
const integrationToken = document.querySelector("#integration-token");
const message = document.querySelector("#message");
document.querySelector("#extension-id").textContent = chrome.runtime.id;

const current = await chrome.storage.local.get(SETTINGS_KEY);
let previousSettings = current[SETTINGS_KEY] ?? {};
input.value = current[SETTINGS_KEY]?.appOrigin ?? "";
aiEnabled.checked = current[SETTINGS_KEY]?.aiBrokerEnabled === true;
brokerUrl.value = current[SETTINGS_KEY]?.brokerUrl ?? DEFAULT_BROKER_URL;
integrationToken.value = current[SETTINGS_KEY]?.integrationToken ?? "";

const originWarning = document.querySelector("#app-origin-warning");
const originStatus = document.querySelector("#app-origin-status");
originWarning.hidden = !input.value.startsWith("http:") || Boolean(normalizeAppOrigin(input.value));
document.querySelector("#save-app-origin").addEventListener("click", async () => {
  const origin = normalizeAppOrigin(input.value.trim(), false);
  originStatus.hidden = false;
  if (!origin) {
    originStatus.textContent = t("HTTPS の URL を入力してください。");
    input.focus();
    return;
  }
  try {
    const latest = (await chrome.storage.local.get(SETTINGS_KEY))[SETTINGS_KEY] ?? {};
    previousSettings = { ...latest, appOrigin: origin };
    await chrome.storage.local.set({ [SETTINGS_KEY]: previousSettings });
    input.value = origin;
    originWarning.hidden = true;
    originStatus.textContent = t("接続先を登録しました。");
  } catch {
    originStatus.textContent = t("接続先を保存できませんでした。もう一度お試しください。");
  }
});

const updateAiFields = () => {
  document.querySelector("#ai-fields").classList.toggle("disabled", !aiEnabled.checked);
  brokerUrl.disabled = !aiEnabled.checked;
  integrationToken.disabled = !aiEnabled.checked;
};
aiEnabled.addEventListener("change", updateAiFields);
updateAiFields();

document.querySelector("#save").addEventListener("click", async () => {
  try {
    const appOrigin = appOriginToSave(input.value);
    if (appOrigin === null) throw new Error("HTTPS_REQUIRED");
    const normalizedBroker = normalizeLoopbackBrokerUrl(brokerUrl.value);
    if (aiEnabled.checked && (!normalizedBroker || !isValidIntegrationToken(integrationToken.value.trim()))) throw new Error("INVALID_AI_SETTINGS");
    if (previousSettings.aiBrokerEnabled) await chrome.runtime.sendMessage({ type: "KV_AI_PREPARE_SETTINGS_CHANGE" });
    const nextSettings = {
        appOrigin,
        ...brokerSwitchAfterSave(previousSettings, aiEnabled.checked),
        brokerUrl: normalizedBroker || DEFAULT_BROKER_URL,
        integrationToken: aiEnabled.checked ? integrationToken.value.trim() : "",
        ...(previousSettings.integrationTokenVersion !== undefined
          && previousSettings.integrationToken === integrationToken.value.trim()
          && previousSettings.brokerUrl === (normalizedBroker || DEFAULT_BROKER_URL)
          ? { integrationTokenVersion: previousSettings.integrationTokenVersion } : {}),
    };
    await chrome.storage.local.set({ [SETTINGS_KEY]: nextSettings });
    previousSettings = nextSettings;
    await chrome.runtime.sendMessage({ type: "KV_AI_SETTINGS_CHANGED" });
    input.value = appOrigin;
    originWarning.hidden = true;
    brokerUrl.value = normalizedBroker || DEFAULT_BROKER_URL;
    message.textContent = aiEnabled.checked ? t("保存しました。AI要求は拡張画面での毎回の承認が必要です。") : t("保存しました。AI入力連携は無効です。");
  } catch (error) {
    message.textContent = error instanceof Error && error.message === "INVALID_AI_SETTINGS"
      ? t("接続先は http://127.0.0.1 だけ、連携トークンは43文字のBase64URLにしてください。")
      : t("鍵ハブアプリにはHTTPSのURLを入力してください。開発時だけlocalhostを利用できます。");
  }
});

// "Copy the one-time code after filling" is saved on its own as soon as the box changes; it starts off.
const totpAfterFillCopy = document.querySelector("#totp-after-fill-copy");
const totpAfterFillStatus = document.querySelector("#totp-after-fill-status");
const storedTotpAfterFill = await chrome.storage.local.get(TOTP_AFTER_FILL_SETTINGS_STORE);
totpAfterFillCopy.checked = normalizeTotpAfterFillSettings(storedTotpAfterFill[TOTP_AFTER_FILL_SETTINGS_STORE]).copyCode;
totpAfterFillCopy.addEventListener("change", async () => {
  const next = normalizeTotpAfterFillSettings({ copyCode: totpAfterFillCopy.checked });
  await chrome.storage.local.set({ [TOTP_AFTER_FILL_SETTINGS_STORE]: next });
  totpAfterFillStatus.textContent = next.copyCode ? t("ログインを入れたときに確認コードを写します。") : t("確認コードは写しません。");
});

// ---- Connection to the desktop app ----
const desktopStatus = document.querySelector("#desktop-status");
const desktopConnect = document.querySelector("#desktop-connect");
const desktopNumber = document.querySelector("#desktop-number");
const desktopCode = document.querySelector("#desktop-code");
let shownCode = "";

async function showDesktopConnection(text = "") {
  const state = await chrome.runtime.sendMessage({ type: "KV_DESKTOP_STATUS" });
  desktopConnect.textContent = state?.connected ? t("つなぎ直す") : t("デスクトップとつなぐ");
  desktopStatus.textContent = text || (state?.connected ? t("デスクトップの鍵ハブとつながっています。") : t("まだつながっていません。"));
}

desktopConnect.addEventListener("click", async () => {
  desktopConnect.disabled = true;
  desktopNumber.hidden = true;
  desktopStatus.textContent = t("デスクトップの鍵ハブに問い合わせています…");
  const answer = await chrome.runtime.sendMessage({ type: "KV_DESKTOP_CONNECT" }).catch(() => null);
  desktopConnect.disabled = false;
  if (!answer?.ok) { await showDesktopConnection(errorMessage(answer?.error ?? "DESKTOP_SESSION_UNAVAILABLE")); return; }
  shownCode = answer.code;
  desktopCode.textContent = readableCode(shownCode);
  desktopStatus.textContent = "";
  desktopNumber.hidden = false;
});

async function answerDesktopNumber(same) {
  desktopNumber.hidden = true;
  const answer = await chrome.runtime.sendMessage({ type: "KV_DESKTOP_CONNECT_ANSWER", same, code: shownCode }).catch(() => null);
  if (!answer?.ok) await showDesktopConnection(errorMessage(answer?.error ?? "DESKTOP_SESSION_UNAVAILABLE"));
  else if (same) await showDesktopConnection(t("この拡張の側は済みました。デスクトップで「OK」を押すと使えます。"));
  else await showDesktopConnection(t("つなぎませんでした。デスクトップに番号が出ている時は「キャンセル」を押してください。"));
}
document.querySelector("#desktop-same").addEventListener("click", () => answerDesktopNumber(true));
document.querySelector("#desktop-different").addEventListener("click", () => answerDesktopNumber(false));
await showDesktopConnection();
