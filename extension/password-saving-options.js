import { savingControls } from "./password-saving.js";
import { t } from "./i18n.js";

const stop = document.querySelector("#stop-password-saving");
const release = document.querySelector("#release-password-saving");
const status = document.querySelector("#password-saving-status");
const privacyPermission = { permissions: ["privacy"] };
let changing = false;
let revision = 0;

function describe(setting) {
  const effective = setting.value ? t("有効") : t("無効");
  switch (setting.levelOfControl) {
    case "controlled_by_this_extension": return t("鍵ハブが設定を管理しています。保存案内は{effective}です。", { effective });
    case "controlled_by_other_extensions": return t("ほかの拡張が設定を管理しています。保存案内は{effective}です。", { effective });
    case "controllable_by_this_extension": return t("ブラウザの保存案内は{effective}です。", { effective });
    default: return t("この拡張では設定を変更できません。保存案内は{effective}です。管理ポリシーを確認してください。", { effective });
  }
}

async function refresh(prefix = "") {
  const request = ++revision;
  stop.disabled = true;
  release.disabled = true;
  try {
    const allowed = await chrome.permissions.contains(privacyPermission);
    if (request !== revision) return;
    if (!allowed) {
      status.textContent = prefix || t("保存案内を止める際に、ブラウザ設定を変更する権限を求めます。");
      stop.disabled = false;
      return;
    }
    const api = chrome.privacy?.services?.passwordSavingEnabled;
    if (!api) {
      status.textContent = t("このブラウザでは、拡張から保存案内の設定を確認できません。");
      return;
    }
    const setting = await api.get({});
    if (request !== revision) return;
    const controls = savingControls(setting);
    stop.disabled = !controls.stop;
    release.disabled = !controls.release;
    status.textContent = prefix + describe(setting);
  } catch {
    if (request === revision) status.textContent = t("保存案内の設定を確認できませんでした。");
  }
}

async function change(turnOff) {
  if (changing) return;
  changing = true;
  ++revision;
  stop.disabled = true;
  release.disabled = true;
  let message = "";
  try {
    if (turnOff && !(await chrome.permissions.request(privacyPermission))) {
      message = t("権限が許可されなかったため、設定を変更しませんでした。");
    } else {
      const api = chrome.privacy?.services?.passwordSavingEnabled;
      if (api) {
        const before = savingControls(await api.get({}));
        if (turnOff && before.stop) await api.set({ value: false, scope: "regular" });
        if (!turnOff && before.release) await api.clear({ scope: "regular" });
      }
    }
  } catch {
    message = t("設定を変更できませんでした。");
  } finally {
    await refresh(message);
    changing = false;
  }
}

stop.addEventListener("click", () => void change(true));
release.addEventListener("click", () => void change(false));
window.addEventListener("focus", () => { if (!changing) void refresh(); });
void refresh();
