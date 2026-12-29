import { classifyAutofillUrl, normalizeAppOrigin } from "./security.js";
import { errorMessage } from "./errors.js";
import { t, translatePage } from "./i18n.js";

// Our own tools register under their original names (the broker compares them); show the product name.
const shownAppName = registered => String(registered).replace(/^Key[ -]Vault (CLI|Desktop)$/, "KagiHub $1");

translatePage();
const listed = (words) => words.join(t("、"));

const status = document.querySelector("#status");
const candidatesRoot = document.querySelector("#candidates");
const openVaultRegister = document.querySelector("#open-vault-register");
// With no entry for the page, the next step is registering one in Key Vault; one press gets there.
openVaultRegister.addEventListener("click", async () => {
  openVaultRegister.disabled = true;
  const result = await chrome.runtime.sendMessage({ type: "KV_PASSWORD_CAPTURE_OPEN_VAULT" }).catch(() => null);
  openVaultRegister.disabled = false;
  if (result?.ok !== true) status.textContent = t("鍵ハブを開けません。「接続設定」で接続先を確認してください。");
});
const aiApproval = document.querySelector("#ai-approval");
const aiRequestsRoot = document.querySelector("#ai-requests");
const appHandoff = document.querySelector("#app-handoff");
const appHandoffsRoot = document.querySelector("#app-handoffs");
const appPairing = document.querySelector("#app-pairing");
const appPairingsRoot = document.querySelector("#app-pairings");
const submitConfirm = document.querySelector("#submit-confirm");
const submitConfirmationsRoot = document.querySelector("#submit-confirmations");
document.querySelector("#open-options").addEventListener("click", () => chrome.runtime.openOptionsPage());
// The person may have changed the key in the browser's shortcut settings.
const autoTypeKey = (await chrome.commands.getAll().catch(() => [])).find((command) => command.name === "autotype")?.shortcut;
document.querySelector("#autotype-key").textContent = autoTypeKey || t("未設定");

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
const autoTypeResponse = tab?.id ? await chrome.runtime.sendMessage({ type: "KV_AUTOTYPE_NOTICE", tabId: tab.id }) : null;
const autoTypeNotice = autoTypeResponse?.notice ?? null;

const autoTypeStatus = (reason) => errorMessage(reason);

// One click per stage: the confirmed {ENTER}/{NEXT} step is the only way a submit reaches the page.
async function renderSubmitConfirmation(pending) {
  submitConfirm.hidden = false;
  const card = document.createElement("article");
  card.className = "ai-request submit-confirmation";
  const heading = document.createElement("h2");
  heading.textContent = t("この画面で送信します（{stageNumber}段目 / 全{totalStages}段）", { stageNumber: pending.stageNumber, totalStages: pending.totalStages });
  const details = document.createElement("dl");
  details.append(
    detailRow(t("送信先"), pending.origin),
    detailRow(t("操作"), pending.mode === "enter" ? t("Enterキー相当") : t("「次へ」/送信ボタン")),
    detailRow(t("項目"), pending.title),
    detailRow(t("所属先"), pending.path),
    detailRow("ID", pending.usernameHint),
  );
  const note = document.createElement("p");
  note.className = "privacy-note";
  note.textContent = t("入力は済んでいます。「送信」を押した場合だけ、この段を送信して次の入力欄を探します。AIはこのボタンを代行できません。");
  const actions = document.createElement("div");
  actions.className = "approval-actions";
  const cancel = document.createElement("button"); cancel.type = "button"; cancel.className = "deny"; cancel.textContent = t("中止");
  const approve = document.createElement("button"); approve.type = "button"; approve.className = "approve"; approve.textContent = t("送信");
  const decide = async (approved) => {
    cancel.disabled = true; approve.disabled = true;
    // The popup stays open until the worker answers: a failed submit is shown here instead of vanishing with the window.
    const result = await chrome.runtime.sendMessage({ type: "KV_AUTOTYPE_SUBMIT_CONFIRM", executionId: pending.executionId, approved }).catch(() => null);
    if (!approved) { card.remove(); if (!submitConfirmationsRoot.childElementCount) submitConfirm.hidden = true; return; }
    if (result?.ok) {
      card.remove();
      if (result.awaitingConfirmation || result.awaiting) {
        // The next stage already waits for its own click: show it in this popup instead of relying on openPopup() succeeding while we are open.
        const next = await chrome.runtime.sendMessage({ type: "KV_AUTOTYPE_SUBMIT_PENDING", tabId: tab?.id }).catch(() => null);
        if (next?.pending) { await renderSubmitConfirmation(next.pending); return; }
      }
      if (!submitConfirmationsRoot.childElementCount) submitConfirm.hidden = true;
      window.close();
      return;
    }
    const warning = document.createElement("p");
    warning.className = "approval-warning";
    warning.textContent = autoTypeStatus(result?.error ?? "AUTO_TYPE_RULE_REQUIRED");
    card.append(warning);
  };
  cancel.addEventListener("click", () => { void decide(false); });
  approve.addEventListener("click", () => { void decide(true); });
  actions.append(cancel, approve);
  card.append(heading, details, note, actions);
  submitConfirmationsRoot.append(card);
}

function detailRow(label, value) {
  const row = document.createElement("div");
  const term = document.createElement("dt");
  const detail = document.createElement("dd");
  term.textContent = label;
  detail.textContent = value;
  row.append(term, detail);
  return row;
}

function renderPaymentApproval(request, context) {
  aiApproval.hidden = false;
  const card = document.createElement("article");
  card.className = "ai-request";
  const heading = document.createElement("h2");
  heading.textContent = t("支払い欄へ入力");
  const verified = document.createElement("dl");
  verified.append(detailRow(t("ブラウザーで確認したドメイン"), context.host));
  if (context.paymentOrigin) verified.append(detailRow(t("カード入力先"), context.paymentOrigin));
  const displayed = document.createElement("fieldset");
  const caption = document.createElement("legend");
  caption.textContent = t("決済ページの表示内容");
  const details = document.createElement("dl");
  if (context.merchant) details.append(detailRow(t("店名"), context.merchant));
  details.append(detailRow(context.manualTotal ? t("選んだ合計表示") : t("請求額"), `${context.amount} ${context.currency}`));
  displayed.append(caption, details);
  const amount = document.createElement("input");
  const currency = document.createElement("input");
  if (context.manualTotal) {
    amount.inputMode = "decimal";
    amount.maxLength = 14;
    currency.maxLength = 3;
    const amountLabel = document.createElement("label");
    const currencyLabel = document.createElement("label");
    amountLabel.append(t("金額を入力 "), amount);
    currencyLabel.append(t("通貨コードを入力 "), currency);
    displayed.append(amountLabel, currencyLabel);
  }
  const selection = document.createElement("label");
  const picker = document.createElement("select");
  const placeholder = new Option(t("カードを選ぶ"), "", true, true);
  placeholder.disabled = true;
  picker.append(placeholder);
  for (const option of context.cards) picker.add(new Option(`${option.title} · ${option.path}`, option.id));
  selection.append(t("使用するカード "), picker);
  const codeLabel = document.createElement("label");
  codeLabel.hidden = true;
  const code = document.createElement("input");
  code.type = "checkbox";
  codeLabel.append(code, t(" セキュリティコードも入力"));
  const note = document.createElement("p");
  note.className = "privacy-note";
  note.textContent = t("注文の確定はご自身で行ってください。");
  const actions = document.createElement("div");
  actions.className = "approval-actions";
  const deny = document.createElement("button");
  deny.type = "button";
  deny.className = "deny";
  deny.textContent = t("拒否");
  const approve = document.createElement("button");
  approve.type = "button";
  approve.className = "approve";
  approve.textContent = t("1回だけ入力");
  approve.disabled = true;
  const updateApprove = () => {
    approve.disabled = !picker.value || (context.manualTotal && (!amount.value.trim() || !currency.value.trim()));
  };
  amount.addEventListener("input", updateApprove);
  currency.addEventListener("input", updateApprove);
  picker.addEventListener("change", () => {
    updateApprove();
    code.checked = false;
    codeLabel.hidden = !context.cards.find(option => option.id === picker.value)?.securityCode;
  });
  deny.addEventListener("click", async () => {
    deny.disabled = true;
    approve.disabled = true;
    await chrome.runtime.sendMessage({ type: "KV_AI_DENY", requestId: request.requestId });
    card.remove();
    if (!aiRequestsRoot.childElementCount) aiApproval.hidden = true;
  });
  approve.addEventListener("click", async () => {
    deny.disabled = true;
    approve.disabled = true;
    picker.disabled = true;
    code.disabled = true;
    amount.disabled = true;
    currency.disabled = true;
    const manualTotal = context.manualTotal ? { amount: amount.value.trim(), currency: currency.value.trim().toUpperCase() } : undefined;
    const result = await chrome.runtime.sendMessage({
      type: "KV_AI_APPROVE", approvalId: context.approvalId, tabId: tab.id,
      cardChoice: { itemId: picker.value, includeSecurityCode: code.checked, manualTotal },
    }).catch(() => null);
    if (result?.ok) { window.close(); return; }
    if (context.manualTotal && result?.error === "PAYMENT_MISMATCH") {
      deny.disabled = picker.disabled = code.disabled = amount.disabled = currency.disabled = false;
      updateApprove();
      note.textContent = t("金額と通貨が、選んだ合計表示と一致しません。");
      note.setAttribute("role", "status");
      return;
    }
    const caution = t("入力結果を確認してください。やり直す場合は新しい承認が必要です。");
    note.textContent = result?.error ? `${errorMessage(result.error)} ${caution}` : caution;
    note.setAttribute("role", "status");
  });
  actions.append(deny, approve);
  card.append(heading, verified, displayed, selection, codeLabel, note, actions);
  aiRequestsRoot.append(card);
}

async function renderAiRequest(request) {
  if (!tab?.id) return;
  const context = await chrome.runtime.sendMessage({ type: "KV_AI_APPROVAL_CONTEXT", requestId: request.requestId, tabId: tab.id });
  if (context?.error === "PAYMENT_FRAME_UNSUPPORTED") {
    aiApproval.hidden = false;
    const warning = document.createElement("p");
    warning.className = "ai-request approval-warning";
    warning.textContent = errorMessage(context.error);
    aiRequestsRoot.append(warning);
    return;
  }
  if (context?.manualSelectionNeeded) {
    aiApproval.hidden = false;
    const hint = document.createElement("p");
    hint.className = "ai-request";
    hint.textContent = t("決済ページで金額と通貨コードを含む合計表示（例 19.50 USD）を選択し、拡張機能を開き直してください。");
    aiRequestsRoot.append(hint);
    return;
  }
  if (!context?.ok) return;
  if (context.kind === "card_fill") { renderPaymentApproval(request, context); return; }
  aiApproval.hidden = false;
  const card = document.createElement("article");
  card.className = "ai-request";
  const heading = document.createElement("h2");
  heading.textContent = context.title;
  const details = document.createElement("dl");
  details.append(
    detailRow(t("現在の画面"), context.actualOrigin || t("確認できません")),
    detailRow(t("所属先"), context.path),
    detailRow("ID", context.usernameHint),
    detailRow(t("入力項目"), listed(context.fields)),
  );
  const privacy = document.createElement("p");
  privacy.className = "privacy-note";
  privacy.textContent = t("この件名・所属先・マスクIDは拡張内だけに表示され、AIへ返りません。フォームは送信しません。");
  card.append(heading, details, privacy);
  if (!context.eligible) {
    const warning = document.createElement("p");
    warning.className = "approval-warning";
    warning.textContent = t("依頼先と現在のページが一致しないか、許可対象外のHTTPページのため拒否しました。");
    card.append(warning);
  } else {
    const actions = document.createElement("div");
    actions.className = "approval-actions";
    const deny = document.createElement("button");
    deny.type = "button";
    deny.className = "deny";
    deny.textContent = t("拒否");
    const approve = document.createElement("button");
    approve.type = "button";
    approve.className = "approve";
    approve.textContent = t("1回だけ入力");
    let lanConfirmation = null;
    if (context.lanHttp) {
      const warning = document.createElement("div");
      warning.className = "lan-http-warning";
      const warningText = document.createElement("p");
      warningText.textContent = t("暗号化されていないLAN内HTTPへ入力します。対象: {actualOrigin}", { actualOrigin: context.actualOrigin });
      const confirmLabel = document.createElement("label");
      lanConfirmation = document.createElement("input");
      lanConfirmation.type = "checkbox";
      confirmLabel.append(lanConfirmation, document.createTextNode(context.lanRisk === "single-label-dns"
        ? t("単一ホスト名はDNSの参照先が変わる危険も理解し、このURLへ1回だけ入力します")
        : t("同じLAN上で内容を見られる危険を理解し、このURLへ1回だけ入力します")));
      warning.append(warningText, confirmLabel);
      card.append(warning);
      approve.disabled = true;
      approve.textContent = t("LAN HTTPへ1回だけ入力");
      lanConfirmation.addEventListener("change", () => { approve.disabled = !lanConfirmation.checked; });
    }
    deny.addEventListener("click", async () => {
      deny.disabled = true; approve.disabled = true;
      await chrome.runtime.sendMessage({ type: "KV_AI_DENY", requestId: request.requestId });
      card.remove();
      if (!aiRequestsRoot.childElementCount) aiApproval.hidden = true;
    });
    approve.addEventListener("click", async () => {
      deny.disabled = true; approve.disabled = true;
      const result = await chrome.runtime.sendMessage({ type: "KV_AI_APPROVE", approvalId: context.approvalId, tabId: tab.id, lanHttpConfirmed: lanConfirmation?.checked === true });
      if (result?.ok) window.close();
      else {
        const warning = document.createElement("p");
        warning.className = "approval-warning";
        warning.textContent = errorMessage(result?.error, t("安全に入力できるフォームを1つに決められませんでした。"));
        card.append(warning);
      }
    });
    actions.append(deny, approve);
    card.append(actions);
  }
  aiRequestsRoot.append(card);
}

function sectionLabel(text) {
  const label = document.createElement("p");
  label.className = "handoff-group";
  label.textContent = text;
  return label;
}

/**
 * Asks whether to connect "<name> (<executable path>, first 8 digits of the hash)" to the vault.
 *
 * The person sees what the broker observed on the connection, not what the app claims. No approve button while
 * locked: as with grants, no permission is created while the vault is closed.
 */
function renderAppPairing(pairing, locked) {
  appPairing.hidden = false;
  const card = document.createElement("article");
  card.className = "ai-request";
  const heading = document.createElement("h2");
  heading.textContent = t("{displayName} を金庫に接続しますか", { displayName: shownAppName(pairing.displayName) });
  const details = document.createElement("dl");
  details.append(
    detailRow(t("アプリ名"), `${shownAppName(pairing.displayName)} (${pairing.appId})`),
    detailRow(t("実行ファイル"), pairing.binaryPath),
    detailRow(t("ハッシュ"), `SHA-256 ${pairing.shortHash}…`),
  );
  card.append(heading, details);
  const compare = document.createElement("p");
  if (pairing.code) {
    const code = document.createElement("p");
    code.className = "pairing-code";
    code.textContent = `${pairing.code.slice(0, 3)} ${pairing.code.slice(3)}`;
    card.append(code);
    compare.textContent = t("アプリに出ている番号と同じ時だけ、許可してください。");
  } else {
    compare.textContent = t("このアプリは番号を出せません。いま自分でつないだ時だけ、許可してください。");
  }
  card.append(compare);
  const privacy = document.createElement("p");
  privacy.className = "privacy-note";
  privacy.textContent = t("接続を許可すると、このアプリ専用の接続鍵が1回だけ発行され、以後このアプリは鍵ハブへ資格情報を要求できるようになります。要求のたびに何を渡すかは、これまでどおり別に承認します。接続はアプリの「アプリへの受け渡し履歴」からいつでも取り消せます。");
  card.append(privacy);
  if (locked) {
    const warning = document.createElement("p");
    warning.className = "approval-warning";
    warning.textContent = t("鍵ハブが施錠されています。アプリを開いて解錠すると、この接続を承認できます。");
    card.append(warning);
    appPairingsRoot.append(card);
    return;
  }
  const actions = document.createElement("div");
  actions.className = "approval-actions";
  const deny = document.createElement("button"); deny.type = "button"; deny.className = "deny"; deny.textContent = t("拒否");
  const approve = document.createElement("button"); approve.type = "button"; approve.className = "approve"; approve.textContent = t("接続を許可");
  const fail = (message) => {
    const warning = document.createElement("p");
    warning.className = "approval-warning";
    warning.textContent = message;
    card.append(warning);
  };
  deny.addEventListener("click", async () => {
    deny.disabled = true; approve.disabled = true;
    await chrome.runtime.sendMessage({ type: "KV_APP_PAIRING_DENY", pairingId: pairing.pairingId });
    card.remove();
    if (!appPairingsRoot.childElementCount) appPairing.hidden = true;
  });
  approve.addEventListener("click", async () => {
    deny.disabled = true; approve.disabled = true;
    const result = await chrome.runtime.sendMessage({ type: "KV_APP_PAIRING_APPROVE", pairingId: pairing.pairingId });
    if (result?.ok) {
      // Say so when the ledger could not be saved: after the broker restarts, this approval is needed again.
      if (result.persisted === false) fail(t("接続を許可しましたが、この許可を保存できませんでした。鍵ハブのbrokerを再起動すると、もう一度承認が必要になります。"));
      else window.close();
      return;
    }
    fail(result?.error === "EXPIRED" ? t("接続要求が期限切れです。アプリ側でもう一度やり直してください。") : errorMessage(result?.error, t("接続を許可できませんでした。")));
  });
  actions.append(deny, approve);
  card.append(actions);
  appPairingsRoot.append(card);
}

async function renderAppHandoff(pending) {
  const context = await chrome.runtime.sendMessage({ type: "KV_APP_HANDOFF_CONTEXT", handoffId: pending.handoffId });
  if (!context?.ok) return;
  appHandoff.hidden = false;
  const card = document.createElement("article");
  card.className = "ai-request";
  const rotation = context.purpose === "mail_password_rotation";
  const provision = context.purpose === "mail_account_provision";
  const heading = document.createElement("h2");
  heading.textContent = rotation
    ? t("{displayName} がメールボックスのパスワード更新のため資格情報を要求", { displayName: shownAppName(context.displayName) })
    : provision
      ? t("{displayName} がメールボックス作成のため資格情報を要求", { displayName: shownAppName(context.displayName) })
      : t("{displayName} が資格情報を要求", { displayName: shownAppName(context.displayName) });
  const details = document.createElement("dl");
  details.append(
    detailRow(t("目的"), context.purposeLabel),
    detailRow(t("メール"), context.match.email || t("指定なし")),
    detailRow(t("ホスト"), context.match.hosts.length ? listed(context.match.hosts) : t("指定なし")),
    ...(context.apiMatch ? [detailRow(t("APIキーのホスト"), listed(context.apiMatch.hosts) || t("指定なし"))] : []),
    detailRow(t("配送先"), t("登録済みローカルアプリ ({appId}, 127.0.0.1)", { appId: context.appId })),
  );
  const privacy = document.createElement("p");
  privacy.className = "privacy-note";
  privacy.textContent = rotation
    ? t("承認すると、選んだ項目の現在のパスワードと、鍵ハブがここで作る新しいパスワード{value}を、この拡張からアプリのloopback受け口へ1回だけ直接渡します。値は画面にも記録にも出しません。新しい値は結果が確定するまで保留として保持し、現在の値は消しません。", { value: context.apiMatch ? t("、および選んだAPIキー") : "" })
    // The password is the one the vault already holds for that address - nothing is generated here,
    // so the vault stays the authoritative copy of the mailbox that is about to exist.
    : provision
      ? t("承認すると、選んだ項目のIDとパスワード、および選んだAPIキーを、この拡張からアプリのloopback受け口へ1回だけ直接渡します。パスワードはこの金庫が持っている値をそのまま使い、ここでは新しく作りません。値は画面にも記録にも出しません。")
      : t("承認した1件のIDとパスワードだけを、この拡張からアプリのloopback受け口へ1回だけ直接渡します。AI・broker・ログには渡りません。");
  card.append(heading, details);
  // A rotation whose promote / rollback never came back is surfaced before another one is approved.
  for (const item of context.unresolved ?? []) {
    const stale = document.createElement("p");
    stale.className = "approval-warning";
    stale.textContent = t("未確定のパスワード更新があります ({value} / 約{hoursWaiting}時間経過)。メールボックスに新旧どちらの値が入っているかを確認してから承認してください。", { value: item.credentialPath || t("対象不明"), hoursWaiting: item.hoursWaiting });
    card.append(stale);
  }
  let selectedId = !context.apiMatch && context.candidates.length === 1 ? context.candidates[0].id : null;
  let selectedApiId = null;
  const refreshApprove = () => { approve.disabled = !selectedId || (context.apiMatch ? !selectedApiId : false); };
  const renderCandidates = (candidates, group, onSelect) => {
    const list = document.createElement("div");
    list.className = "handoff-candidates";
    for (const candidate of candidates) {
      const label = document.createElement("label");
      label.className = "handoff-candidate";
      const radio = document.createElement("input");
      radio.type = "radio"; radio.name = `handoff-${group}-${context.handoffId}`; radio.value = candidate.id;
      radio.checked = group === "cred" && candidate.id === selectedId;
      const text = document.createElement("span");
      const title = document.createElement("strong"); title.textContent = candidate.title;
      const path = document.createElement("span"); path.className = "path"; path.textContent = candidate.path;
      const hint = document.createElement("span"); hint.className = "hint";
      hint.textContent = t("ID: {usernameHint} · 一致: {matchReason}{value}", { usernameHint: candidate.usernameHint, matchReason: candidate.matchReason, value: candidate.siteOrigin ? ` · ${candidate.siteOrigin}` : "" });
      text.append(title, path, hint);
      label.append(radio, text);
      radio.addEventListener("change", () => { onSelect(radio.value); refreshApprove(); });
      list.append(label);
    }
    return list;
  };
  const missing = (message) => {
    const warning = document.createElement("p");
    warning.className = "approval-warning";
    warning.textContent = message;
    card.append(warning);
  };
  if (context.candidates.length === 0) {
    missing(provision
      // The address does not exist at the provider yet, so the entry has to be in the vault first -
      // Key Vault does not generate the password, it hands over the one it already holds.
      ? t("作成するアドレスの項目が鍵ハブにありません。先に金庫でそのアドレスの項目 (パスワードを含む) を作ってから、もう一度要求してください。")
      : t("一致する資格情報がありません。拒否するか、鍵ハブに該当ホスト/IDの項目を登録してください。"));
  } else {
    if (context.apiMatch) card.append(sectionLabel(provision ? t("作成するメールボックスの資格情報") : t("メールボックスの資格情報")));
    card.append(renderCandidates(context.candidates, "cred", (value) => { selectedId = value; }));
  }
  if (context.apiMatch) {
    card.append(sectionLabel(t("プロバイダのAPIキー")));
    if (context.apiCandidates.length === 0) missing(t("APIキーの項目が見つかりません。ホストのURLで鍵ハブに登録してから、もう一度要求してください。"));
    else card.append(renderCandidates(context.apiCandidates, "api", (value) => { selectedApiId = value; }));
  }
  card.append(privacy);
  // The executable differs from the grant's record. Show both paths and hash prefixes and let the person decide.
  if (context.autoReason === "APP_IDENTITY_CHANGED" && context.grantIdentity && context.appIdentity) {
    const changed = document.createElement("div");
    changed.className = "identity-warning";
    changed.append(paragraph(errorMessage("APP_IDENTITY_CHANGED")));
    const rows = document.createElement("dl");
    rows.append(
      detailRow(t("以前 (許可した実行ファイル)"), `${context.grantIdentity.path} · ${context.grantIdentity.shortHash}`),
      detailRow(t("今回 (接続元の実行ファイル)"), `${context.appIdentity.path} · ${context.appIdentity.shortHash}`),
    );
    changed.append(rows);
    card.append(changed);
  } else if (context.autoReason === "GRANT_RATE_LIMITED" || context.autoReason === "APP_IDENTITY_UNKNOWN") {
    card.append(paragraph(errorMessage(context.autoReason), "approval-warning"));
  }
  if (context.canRemember && context.candidates.length > 0) {
    card.append(paragraph(t("「渡して許可する」を押すと、このアプリと選んだ項目の組み合わせを覚えます。許可は金庫の「アプリへの受け渡し履歴」で取り消せます。"), "privacy-note"));
  }
  const actions = document.createElement("div");
  actions.className = "approval-actions";
  const deny = document.createElement("button"); deny.type = "button"; deny.className = "deny"; deny.textContent = t("拒否");
  const approve = document.createElement("button"); approve.type = "button"; approve.className = "approve"; approve.textContent = context.canRemember ? t("渡して許可する") : t("1回だけ渡す"); approve.disabled = true;
  deny.addEventListener("click", async () => {
    deny.disabled = true; approve.disabled = true;
    await chrome.runtime.sendMessage({ type: "KV_APP_HANDOFF_DENY", handoffId: context.handoffId });
    card.remove();
    if (!appHandoffsRoot.childElementCount) appHandoff.hidden = true;
  });
  approve.addEventListener("click", async () => {
    if (!selectedId) return;
    deny.disabled = true; approve.disabled = true;
    const result = await chrome.runtime.sendMessage({ type: "KV_APP_HANDOFF_APPROVE", handoffId: context.handoffId, selectionId: context.selectionId, credentialId: selectedId, apiCredentialId: selectedApiId ?? "", remember: context.canRemember === true });
    if (result?.ok) window.close();
    else {
      const warning = document.createElement("p");
      warning.className = "approval-warning";
      warning.textContent = result?.error === "EXPIRED" ? t("要求が期限切れです。")
        : result?.error === "CANDIDATE_MISMATCH" ? t("候補が更新されたか、この画面は古くなりました。ポップアップを開き直して最新の表示を確認してください。")
          : errorMessage(result?.error, t("渡せませんでした。"));
      card.append(warning);
    }
  });
  refreshApprove();
  actions.append(deny, approve);
  card.append(actions);
  appHandoffsRoot.append(card);
}

// Fetched in parallel with the tab-bound flows below and rendered last so the popup status is not delayed.
const handoffPromise = chrome.runtime.sendMessage({ type: "KV_APP_HANDOFF_PENDING" }).catch(() => null);
// A connection request does not depend on which page is open, so it is fetched in parallel too.
const pairingPromise = chrome.runtime.sendMessage({ type: "KV_APP_PAIRING_PENDING" }).catch(() => null);

const submitPending = await chrome.runtime.sendMessage({ type: "KV_AUTOTYPE_SUBMIT_PENDING", tabId: tab?.id }).catch(() => null);
if (submitPending?.pending) await renderSubmitConfirmation(submitPending.pending);

const aiResponse = await chrome.runtime.sendMessage({ type: "KV_AI_PENDING", tabId: tab?.id });
if (aiResponse?.ok && Array.isArray(aiResponse.pending)) {
  for (const request of aiResponse.pending) await renderAiRequest(request);
}

const tabPolicy = classifyAutofillUrl(tab?.url ?? "");
if (!tab?.id || !tabPolicy.allowed) {
  if (tab?.url?.startsWith("http:")) status.textContent = t("公開HTTPページには入力しません。HTTPSまたは許可対象のLAN内URLを開いてください。");
  else status.textContent = t("このページでは自動入力できません。");
} else {
  const response = await chrome.runtime.sendMessage({ type: "KV_CANDIDATES", tabId: tab.id });
  if (response?.error === "LOCKED") {
    status.textContent = t("鍵ハブがロックされています。アプリを開いて解錠してください。");
    const { keyVaultSettings } = await chrome.storage.local.get("keyVaultSettings");
    if (normalizeAppOrigin(keyVaultSettings?.appOrigin ?? "")) {
      openVaultRegister.textContent = t("鍵ハブを開く");
      openVaultRegister.hidden = false;
    }
    const desktop = await chrome.runtime.sendMessage({ type: "KV_DESKTOP_STATUS" }).catch(() => null);
    if (desktop?.ok && (!desktop.connected || ["DESKTOP_ANSWER_UNTRUSTED", "DESKTOP_NOT_CONNECTED", "DESKTOP_DENIED"].includes(desktop.trouble))) {
      const connect = document.createElement("button");
      connect.type = "button";
      connect.className = "secondary";
      connect.textContent = desktop.connected ? t("デスクトップとつなぎ直す") : t("デスクトップとつなぐ");
      connect.addEventListener("click", () => { void chrome.runtime.openOptionsPage(); window.close(); });
      if (desktop.connected) candidatesRoot.append(paragraph(errorMessage(desktop.trouble)));
      candidatesRoot.append(connect);
    }
  } else if (!response?.ok) {
    status.textContent = t("候補を取得できませんでした。");
  } else if (response.candidates.length === 0 && (response.fillItems ?? []).length === 0 && (response.useOnly ?? []).length === 0) {
    status.textContent = autoTypeNotice ? autoTypeStatus(autoTypeNotice.reason) : t("このURLに一致する資格情報はありません。");
    openVaultRegister.hidden = false;
    // Offering items only on registered origins is the real defence against phishing, but a silent empty list reads
    // as a broken vault and people type the password by hand. Name the items whose host looks similar.
    for (const item of response.lookalikes ?? []) {
      const warning = document.createElement("div");
      warning.className = "lookalike-warning";
      warning.append(paragraph(t("「{title}」は {expectedHost} 用の項目です。今開いているページ ({origin}) には出せません。", { title: item.title, expectedHost: item.expectedHost, origin: tabPolicy.origin })));
      warning.append(paragraph(t("所属先: {path}", { path: item.path }), "path"));
      warning.append(paragraph(t("ホスト名が登録と違います。URLを確認してください。金庫は一致しないページへは入力しません。手で入力する前に、正しいURLを開き直してください。"), "privacy-note"));
      candidatesRoot.append(warning);
    }
  } else {
    const useOnly = response.useOnly ?? [];
    const fillItems = response.fillItems ?? [];
    status.textContent = autoTypeNotice ? autoTypeStatus(autoTypeNotice.reason) : t("{value}件の候補があります。所属先を確認してください。", { value: response.candidates.length + fillItems.length + useOnly.length });
    // Shared as fill-only: the value is sealed to this extension and never shown; the button only fills.
    for (const candidate of useOnly) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "candidate use-only";
      const title = document.createElement("strong");
      const path = document.createElement("span");
      const hint = document.createElement("span");
      path.className = "path"; hint.className = "hint";
      title.textContent = candidate.title;
      path.textContent = candidate.path;
      hint.textContent = t("自動入力専用 · 値は表示されません");
      button.append(title, path, hint);
      let includeSecurityCode = false;
      button.addEventListener("click", async () => {
        button.disabled = true;
        const fill = await chrome.runtime.sendMessage({ type: "KV_USE_ONLY_FILL", tabId: tab.id, entryRef: candidate.entryRef, includeSecurityCode });
        if (fill?.ok && fill.requiresSecurityCode) {
          includeSecurityCode = true;
          button.classList.add("card-security-code");
          hint.textContent = t("安全コードを入れるには、もう一度押してください");
          button.disabled = false;
        } else if (fill?.ok) window.close();
        else {
          status.textContent = errorMessage(fill?.error, t("入力欄を見つけられませんでした。"));
          button.disabled = false;
        }
      });
      candidatesRoot.append(button);
    }
    for (const candidate of fillItems) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "candidate";
      button.dataset.fillItemId = candidate.id;
      const title = document.createElement("strong");
      const path = document.createElement("span");
      const hint = document.createElement("span");
      path.className = "path"; hint.className = "hint";
      title.textContent = candidate.title;
      path.textContent = candidate.path;
      hint.textContent = candidate.kind === "card" ? t("カードを支払い欄へ入力") : t("住所・身元を入力");
      button.append(title, path, hint);
      let includeSecurityCode = false;
      button.addEventListener("click", async () => {
        button.disabled = true;
        const fill = await chrome.runtime.sendMessage({ type: "KV_FILL_ITEM", tabId: tab.id, itemId: candidate.id, includeSecurityCode });
        if (fill?.ok && fill.requiresSecurityCode) {
          includeSecurityCode = true;
          button.classList.add("card-security-code");
          hint.textContent = t("安全コードを入れるには、もう一度押してください");
          button.disabled = false;
        } else if (fill?.ok) window.close();
        else {
          status.textContent = errorMessage(fill?.error, t("入力欄を見つけられませんでした。"));
          button.disabled = false;
        }
      });
      candidatesRoot.append(button);
    }
    for (const candidate of response.candidates) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "candidate";
      const title = document.createElement("strong");
      const path = document.createElement("span");
      const hint = document.createElement("span");
      path.className = "path"; hint.className = "hint";
      title.textContent = candidate.title;
      path.textContent = candidate.path;
      hint.textContent = t("ID: {usernameHint} · 一致度 {score}", { usernameHint: candidate.usernameHint, score: candidate.score });
      button.append(title, path, hint);
      button.addEventListener("click", async () => {
        button.disabled = true;
        let lanHttpConfirmed = false;
        let confirmationBox = null;
        if (tabPolicy.transport === "lan-http") {
          confirmationBox = document.createElement("div");
          confirmationBox.className = "lan-http-warning manual-lan-confirmation";
          const warning = document.createElement("p");
          warning.textContent = t("暗号化されていないLAN内HTTPです。対象: {origin}", { origin: tabPolicy.origin });
          const risk = document.createElement("p");
          risk.textContent = tabPolicy.risk === "single-label-dns"
            ? t("単一ホスト名はDNSの参照先が変わる危険が残ります。表示中のURLを確認してください。")
            : t("同じLAN上の第三者に通信内容を見られる可能性があります。");
          const actions = document.createElement("div");
          actions.className = "approval-actions";
          const cancel = document.createElement("button"); cancel.type = "button"; cancel.className = "deny"; cancel.textContent = t("戻る");
          const proceed = document.createElement("button"); proceed.type = "button"; proceed.className = "approve"; proceed.textContent = t("このURLへ1回だけ入力");
          actions.append(cancel, proceed); confirmationBox.append(warning, risk, actions); candidatesRoot.append(confirmationBox);
          const confirmed = await new Promise((resolve) => {
            cancel.addEventListener("click", () => resolve(false), { once: true });
            proceed.addEventListener("click", () => resolve(true), { once: true });
          });
          confirmationBox.remove();
          if (!confirmed) { button.disabled = false; return; }
          lanHttpConfirmed = true;
        }
        const fill = await chrome.runtime.sendMessage({ type: "KV_FILL", tabId: tab.id, credentialId: candidate.id, lanHttpConfirmed });
        if (fill?.ok && fill.usernameOnly) {
          status.textContent = t("IDを入れました。次の画面でもう一度この候補を押すと、パスワードを入れます。");
          button.disabled = false;
        } else if (fill?.ok) window.close();
        else {
          status.textContent = errorMessage(fill?.error, t("入力欄を見つけられませんでした。"));
          button.disabled = false;
        }
      });
      candidatesRoot.append(button);
    }
  }
}

// ---- Recording mode: "Record these steps" -> structure-only recording -> DSL proposal -> save as this site's
// Auto-Type rule ----
const macroRecord = document.querySelector("#macro-record");
const macroRecordBody = document.querySelector("#macro-record-body");
const PURPOSE_LABELS = { username: "ID", password: t("パスワード"), totp: t("ワンタイムコード") };
let recordTimer = null;

function recordButton(id, text, className, handler) {
  const button = document.createElement("button");
  button.type = "button"; button.id = id; button.className = className; button.textContent = text;
  button.addEventListener("click", () => { button.disabled = true; void handler(button); });
  return button;
}

function paragraph(text, className = "") {
  const element = document.createElement("p");
  element.textContent = text;
  if (className) element.className = className;
  return element;
}

async function renderRecordSection() {
  if (!tab?.id) return;
  const state = await chrome.runtime.sendMessage({ type: "KV_RECORD_STATUS", tabId: tab.id }).catch(() => null);
  if (!state?.ok) return;
  if (recordTimer) { window.clearInterval(recordTimer); recordTimer = null; }
  macroRecordBody.replaceChildren();
  const recording = state.recording;
  const canRecord = tabPolicy.allowed && tabPolicy.transport !== "lan-http";
  const actions = document.createElement("div");
  actions.className = "record-actions two";
  if (!recording) {
    if (!canRecord) { macroRecord.hidden = true; return; }
    macroRecord.hidden = false;
    macroRecordBody.append(state.suggested
      ? paragraph(t("このサイトの項目には入力ルールがありません。今のログイン手順を記録しますか？"), "record-suggest")
      : paragraph(t("これからこのページで行うログイン操作の構造 (どの欄に入れたか・順番・次へ/Enter・画面の切り替わり) だけを記録し、入力ルールを提案します。入力した文字は記録しません。")));
    actions.className = "record-actions";
    actions.append(recordButton("record-start", t("この手順を記録"), "approve", async (button) => {
      const result = await chrome.runtime.sendMessage({ type: "KV_RECORD_START", tabId: tab.id }).catch(() => null);
      if (result?.ok) { await renderRecordSection(); return; }
      macroRecordBody.append(paragraph(errorMessage(result?.error), "approval-warning")); button.disabled = false;
    }));
    macroRecordBody.append(actions);
    return;
  }
  macroRecord.hidden = false;
  const captured = listed(recording.summary.purposes.map((purpose) => PURPOSE_LABELS[purpose] ?? purpose));
  if (recording.phase === "recording") {
    macroRecordBody.append(paragraph(t("記録中: {stages}段目・{value}秒経過{value2} (上限 60秒・4段)", { stages: recording.summary.stages, value: Math.round(recording.elapsedMilliseconds / 1000), value2: captured ? t("・記録済み: {captured}", { captured }) : "" })));
    if (!recording.forThisTab) macroRecordBody.append(paragraph(t("別のタブで記録中です。そのタブでログインを続けてください。"), "approval-warning"));
    if (recording.needsPermission) macroRecordBody.append(paragraph(errorMessage("PERMISSION_REQUIRED"), "approval-warning"));
    actions.append(
      recordButton("record-cancel", t("中止"), "deny", async () => { await chrome.runtime.sendMessage({ type: "KV_RECORD_CANCEL", recordId: recording.recordId }).catch(() => null); await renderRecordSection(); }),
      recordButton("record-stop", t("記録を終了"), "approve", async () => { await chrome.runtime.sendMessage({ type: "KV_RECORD_STOP", recordId: recording.recordId }).catch(() => null); await renderRecordSection(); }),
    );
    macroRecordBody.append(actions);
    recordTimer = window.setInterval(() => { void renderRecordSection(); }, 1000);
    return;
  }
  if (recording.phase === "proposed" && recording.proposal) {
    const proposal = recording.proposal;
    macroRecordBody.append(paragraph(t("記録した手順 ({stageCount}段){value}", { stageCount: proposal.stageCount, value: captured ? `: ${captured}` : "" })));
    const code = document.createElement("code"); code.id = "record-sequence"; code.textContent = proposal.sequence;
    macroRecordBody.append(code);
    macroRecordBody.append(paragraph(t("対象: {scopeUrl}{value}", { scopeUrl: proposal.scopeUrl, value: proposal.idpOrigins.length ? t(" / 経由origin: {value}", { value: listed(proposal.idpOrigins) }) : "" })));
    if (recording.finishReason && recording.finishReason !== "DONE") macroRecordBody.append(paragraph(errorMessage(recording.finishReason), "approval-warning"));
    const select = document.createElement("select"); select.id = "record-target";
    for (const target of recording.targets) {
      const option = document.createElement("option"); option.value = target.id;
      option.textContent = `${target.title} (${target.path})${target.hasRule ? t(" — 既存ルールを置き換え") : ""}`;
      select.append(option);
    }
    const fresh = document.createElement("option"); fresh.value = ""; fresh.textContent = t("新しい項目として保存 (IDとパスワードは後でアプリに入力)");
    select.append(fresh);
    const title = document.createElement("input"); title.type = "text"; title.id = "record-title"; title.placeholder = t("新しい項目の名前 (省略時はホスト名)"); title.maxLength = 200;
    title.hidden = recording.targets.length > 0;
    select.addEventListener("change", () => { title.hidden = select.value !== ""; });
    if (!state.unlocked) macroRecordBody.append(paragraph(errorMessage("LOCKED"), "approval-warning"));
    macroRecordBody.append(select, title);
    macroRecordBody.append(paragraph(t("保存すると、解錠中の項目に入力ルール (scope URL・手順・経由origin) として登録され、次回はショートカットキーで再現します。アプリは次回同期時に同じルールを暗号化保存します。秘密値は含まれません。"), "privacy-note"));
    actions.append(
      recordButton("record-discard", t("破棄"), "deny", async () => { await chrome.runtime.sendMessage({ type: "KV_RECORD_CANCEL", recordId: recording.recordId }).catch(() => null); await renderRecordSection(); }),
      recordButton("record-save", t("このサイトのマクロとして保存"), "approve", async (button) => {
        const result = await chrome.runtime.sendMessage({ type: "KV_RECORD_SAVE", recordId: recording.recordId, entryId: select.value, title: title.value }).catch(() => null);
        if (result?.ok) { macroRecordBody.replaceChildren(paragraph(t("保存しました: {sequence}", { sequence: result.sequence })), paragraph(t("次回このページでショートカットキーを押すと、この手順で入力します。"), "privacy-note")); return; }
        macroRecordBody.append(paragraph(`${errorMessage(result?.error)}${result?.reason ? ` (${result.reason})` : ""}`, "approval-warning")); button.disabled = false;
      }),
    );
    macroRecordBody.append(actions);
    return;
  }
  macroRecordBody.append(paragraph(`${errorMessage(recording.error ?? "RECORD_EMPTY")}${recording.errorReason ? ` (${recording.errorReason})` : ""}`, "approval-warning"));
  actions.className = "record-actions";
  actions.append(recordButton("record-discard", t("閉じる"), "deny", async () => { await chrome.runtime.sendMessage({ type: "KV_RECORD_CANCEL", recordId: recording.recordId }).catch(() => null); await renderRecordSection(); }));
  macroRecordBody.append(actions);
}

await renderRecordSection();
// Offer to record when a matching entry has no rule and the human starts typing (the worker decides; nothing is recorded).
if (tab?.id && tabPolicy.allowed) void chrome.runtime.sendMessage({ type: "KV_RECORD_OBSERVE", tabId: tab.id }).catch(() => undefined);

const handoffResponse = await handoffPromise;
if (handoffResponse?.ok && Array.isArray(handoffResponse.pending)) {
  for (const pending of handoffResponse.pending) await renderAppHandoff(pending);
}

const pairingResponse = await pairingPromise;
if (pairingResponse?.ok && Array.isArray(pairingResponse.pairings)) {
  for (const pairing of pairingResponse.pairings) renderAppPairing(pairing, pairingResponse.locked === true);
}
