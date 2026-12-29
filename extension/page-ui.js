import { savingControls } from "./password-saving.js";
import { t } from "./i18n.js";

const root = document.querySelector("#root");
const mode = new URL(location.href).searchParams.get("mode");
const token = decodeURIComponent(location.hash.slice(1));
const channel = "key-vault-page-ui-v1";
let selectedIndex = 0;
let hostPort = null;
let resolvePort;
const portReady = new Promise(resolve => { resolvePort = resolve; });
const queuedMessages = [];
const gateRequests = new Map();

function notifyParent(type, detail = {}) {
  const message = { type, token, ...detail };
  if (hostPort) hostPort.postMessage(message);
  else queuedMessages.push(message);
}

function reportReady(empty = false) {
  requestAnimationFrame(() => notifyParent("ready", { empty, height: Math.ceil(document.documentElement.scrollHeight) }));
}

function requestGate() {
  const requestId = crypto.randomUUID();
  return new Promise(resolve => {
    const timeout = setTimeout(() => { gateRequests.delete(requestId); resolve(null); }, 1500);
    gateRequests.set(requestId, proof => { clearTimeout(timeout); resolve(proof); });
    void portReady.then(() => notifyParent("gate", { requestId }));
  });
}

function receiveHostMessage(data) {
  if (data?.token !== token) return;
  if (data.type === "gate-result" && typeof data.requestId === "string") {
    const resolve = gateRequests.get(data.requestId);
    if (!resolve) return;
    gateRequests.delete(data.requestId);
    resolve(data.ok === true && typeof data.proof === "string" ? data.proof : null);
    return;
  }
  if (data.type === "move") {
    const key = data.direction === -1 ? "ArrowUp" : "ArrowDown";
    dispatchEvent(new KeyboardEvent("keydown", { key }));
  }
}

async function perform(action, detail = {}) {
  const proof = await requestGate();
  if (!proof) {
    notifyParent("close");
    return { ok: false, error: "NOT_VISIBLE" };
  }
  return chrome.runtime.sendMessage({ type: "KV_PAGE_UI_ACTION", token, proof, action, ...detail }).catch(() => ({ ok: false }));
}

const generateFailures = {
  VAULT_NOT_BOUND: t("鍵ハブの金庫とつながっていないので、作った値を残せません。金庫を開いてからもう一度押してください。"),
  CAPTURE_QUEUE_FULL: t("保存を待つ候補がいっぱいです。鍵ハブで先に片付けてください。"),
  PASSWORD_RULES_UNAVAILABLE: t("このサイトのパスワードの規則を読めないので、作りませんでした。"),
};

/** A sign-up or change field: make a strong password, after the site is allowed to keep it. */
function renderGenerate(origin) {
  const section = document.createElement("section");
  section.className = "generate";
  const button = document.createElement("button");
  button.type = "button";
  button.className = "candidate";
  button.dataset.action = "generate";
  button.textContent = t("強いパスワードを作って入れる");
  const note = document.createElement("p");
  note.className = "result";
  note.setAttribute("role", "status");
  // The popup closes as soon as the value is filled, so the order of the two saves is told before the click.
  note.textContent = t("作った値は鍵ハブの窓に「保存しますか」と出ます。先に鍵ハブで保存を押し、そのあとサイトの変更を押してください。");
  const run = async (action, control) => {
    control.disabled = true;
    if (action === "enable-capture") {
      // The site permission has to be asked inside the person's click, in this extension frame.
      // Ask only when the site permission is missing; an already-granted site gets no prompt.
      const permission = { origins: [`${origin}/*`] };
      const allowed = await chrome.permissions.contains(permission).catch(() => false) ||
        await chrome.permissions.request(permission).catch(() => false);
      if (!allowed) {
        note.textContent = t("サイトの許しがないので、作りませんでした。");
        control.disabled = false;
        return reportReady();
      }
    }
    const response = await perform(action);
    if (response?.ok) return notifyParent("close", { handled: true });
    if (response?.error === "SITE_NOT_ALLOWED") {
      button.remove();
      const consent = document.createElement("button");
      consent.type = "button";
      consent.className = "candidate";
      consent.dataset.action = "enable-capture";
      consent.textContent = t("このサイトで保存を許して作る");
      consent.addEventListener("click", () => void run("enable-capture", consent));
      note.textContent = t("このサイトはまだ鍵ハブへの保存を許していません。許すと、作った値をこの場で残します。");
      section.prepend(consent);
      return reportReady();
    }
    note.textContent = response?.error === "PASSWORD_RULES_UNSATISFIABLE" && typeof response.message === "string"
      ? t("サイトの規則を満たせないため作りませんでした。{message}", { message: response.message })
      : generateFailures[response?.error] ?? t("作れませんでした。鍵ハブの小窓から確認してください。");
    control.disabled = false;
    reportReady();
  };
  button.addEventListener("click", () => void run("generate", button));
  section.append(button, note);
  root.replaceChildren(section);
  reportReady();
}

function renderInline(result) {
  if (result?.ok === true && result.generate === true && typeof result.origin === "string") return renderGenerate(result.origin);
  if (result?.locked) {
    root.innerHTML = "";
    const open = document.createElement("button");
    open.type = "button";
    open.className = "candidate";
    open.textContent = t("鍵ハブを解錠");
    open.addEventListener("click", async () => {
      open.disabled = true;
      await perform("open-vault");
      notifyParent("close");
    });
    root.append(open);
    reportReady();
    return;
  }
  if (result?.ok !== true || !Array.isArray(result.candidates) || result.candidates.length === 0) {
    reportReady(true);
    return;
  }
  const list = document.createElement("div");
  list.className = "candidates";
  list.setAttribute("role", "listbox");
  list.setAttribute("aria-label", t("鍵ハブの入力候補"));
  for (const [index, candidate] of result.candidates.entries()) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "candidate";
    button.dataset.candidateId = candidate.id;
    button.dataset.kind = candidate.kind;
    button.setAttribute("role", "option");
    button.setAttribute("aria-selected", String(index === selectedIndex));
    const title = document.createElement("strong");
    title.textContent = candidate.title;
    const username = document.createElement("span");
    username.textContent = candidate.username || t("非表示（自動入力専用）");
    button.append(title, username);
    button.addEventListener("click", async () => {
      button.disabled = true;
      const response = await perform("fill", { candidateId: candidate.id, candidateKind: candidate.kind });
      if (response?.ok) notifyParent("close", { handled: true });
      else button.disabled = false;
    });
    list.append(button);
  }
  root.replaceChildren(list);
  reportReady();
}

function renderCapture(result) {
  if (result?.ok !== true) return reportReady(true);
  const section = document.createElement("section");
  section.className = "capture";
  const heading = document.createElement("h1");
  heading.textContent = t("鍵ハブに保存しますか？");
  const summary = document.createElement("p");
  summary.textContent = `${result.title} · ${result.username || t("利用者名なし")}`;
  const actions = document.createElement("div");
  actions.className = "actions";
  const resultLine = document.createElement("p");
  resultLine.className = "result";
  resultLine.setAttribute("role", "status");
  const choices = [
    ["save", t("鍵ハブに保存"), "primary"],
    ["dismiss", t("今回はしない"), ""],
    ["never", t("このサイトでは聞かない"), ""],
  ];
  for (const [action, label, className] of choices) {
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.action = action;
    button.className = className;
    button.textContent = label;
    button.addEventListener("click", async () => {
      for (const choice of actions.querySelectorAll("button")) choice.disabled = true;
      const response = await perform(action);
      if (response?.ok) notifyParent("close", { handled: true });
      else {
        resultLine.textContent = t("操作できませんでした。鍵ハブの小窓から確認してください。");
        for (const choice of actions.querySelectorAll("button")) choice.disabled = false;
      }
    });
    actions.append(button);
  }
  section.append(heading, summary, actions);
  if (result.offerBrowserSaving === true) {
    const stop = document.createElement("button");
    stop.type = "button";
    stop.className = "browser-saving";
    stop.dataset.action = "disable-browser-saving";
    stop.textContent = t("ブラウザの保存の案内を止めて鍵ハブにまとめる");
    stop.addEventListener("click", async () => {
      stop.disabled = true;
      let message = t("ブラウザの保存案内を止められませんでした。");
      try {
        const permission = { permissions: ["privacy"] };
        const allowed = await chrome.permissions.request(permission);
        if (!allowed) message = t("権限が許可されなかったため、設定を変更しませんでした。");
        else {
          const proof = await requestGate();
          if (!proof) throw new Error("NOT_VISIBLE");
          const api = chrome.privacy?.services?.passwordSavingEnabled;
          if (!api) throw new Error("UNAVAILABLE");
          const before = await api.get({});
          const controls = savingControls(before);
          if (before.value === false) message = t("ブラウザの保存案内は既に止まっています。");
          else if (!controls.stop) message = t("この拡張ではブラウザの保存案内を止められません。管理ポリシーやほかの拡張を確認してください。");
          else {
            await api.set({ value: false, scope: "regular" });
            const after = await api.get({});
            message = after.value === false && after.levelOfControl === "controlled_by_this_extension"
              ? t("ブラウザの保存案内を止めました。")
              : t("ブラウザの保存案内を止められませんでした。管理ポリシーやほかの拡張を確認してください。");
          }
        }
      } catch { /* The status below tells the person what happened. */ }
      stop.remove();
      resultLine.textContent = message;
      reportReady();
    });
    section.append(stop);
  }
  section.append(resultLine);
  root.replaceChildren(section);
  reportReady();
}

addEventListener("keydown", event => {
  if (event.key === "Escape") return notifyParent("close");
  if (mode !== "inline" || !["ArrowDown", "ArrowUp", "Enter"].includes(event.key)) return;
  const buttons = [...document.querySelectorAll(".candidate")];
  if (!buttons.length) return;
  event.preventDefault();
  if (event.key === "Enter") return buttons[selectedIndex]?.click();
  selectedIndex = (selectedIndex + (event.key === "ArrowDown" ? 1 : -1) + buttons.length) % buttons.length;
  buttons.forEach((button, index) => button.setAttribute("aria-selected", String(index === selectedIndex)));
  buttons[selectedIndex].focus();
});
addEventListener("message", event => {
  if (hostPort || event.source !== parent || event.data?.channel !== channel || event.data.type !== "connect" ||
    event.data.token !== token || !(event.ports[0] instanceof MessagePort)) return;
  hostPort = event.ports[0];
  hostPort.onmessage = message => receiveHostMessage(message.data);
  hostPort.start();
  resolvePort();
  for (const message of queuedMessages.splice(0)) hostPort.postMessage(message);
});

if (!/^[0-9a-f-]{36}$/u.test(token) || !["inline", "capture"].includes(mode)) reportReady(true);
else chrome.runtime.sendMessage({ type: "KV_PAGE_UI_DATA", token }).then(result => {
  if (mode === "inline") renderInline(result);
  else renderCapture(result);
}).catch(() => reportReady(true));
