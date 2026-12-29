(() => {
  "use strict";

  function noticeDescriptor(value) {
    if (!value || value.type !== "KV_SIGN_IN_WITH_NOTICE" || value.role !== "status" || typeof value.message !== "string" || value.message.length < 1 || value.message.length > 100) return null;
    return { role: "status", textContent: value.message };
  }

  function showNotice(targetDocument, value) {
    const descriptor = noticeDescriptor(value);
    if (!descriptor) return false;
    const host = targetDocument.createElement("div");
    const root = host.attachShadow({ mode: "closed" });
    const notice = targetDocument.createElement("div");
    notice.setAttribute("role", descriptor.role);
    notice.setAttribute("aria-live", "polite");
    const mark = targetDocument.createElement("span");
    mark.setAttribute("aria-hidden", "true");
    mark.textContent = "🔑";
    const name = targetDocument.createElement("strong");
    name.textContent = `${globalThis.chrome?.i18n?.getMessage("brandName") || "KagiHub"}:`;
    const message = targetDocument.createElement("span");
    message.textContent = descriptor.textContent;
    const text = (name, fallback) => globalThis.chrome?.i18n?.getMessage(name) || fallback;
    const dismiss = targetDocument.createElement("button");
    dismiss.type = "button";
    dismiss.textContent = text("close", "Close");
    dismiss.setAttribute("aria-label", text("closeNotice", "Close the KagiHub notice"));
    dismiss.addEventListener("click", () => host.remove(), { once: true });
    Object.assign(dismiss.style, { pointerEvents: "auto", padding: "2px 8px", border: "1px solid currentColor", borderRadius: "4px", background: "transparent", color: "inherit", font: "inherit", cursor: "pointer" });
    notice.append(mark, name, message, dismiss);
    Object.assign(notice.style, {
      position: "fixed", insetBlockStart: "16px", insetInlineStart: "50%", transform: "translateX(-50%)",
      display: "flex", alignItems: "center", flexWrap: "wrap", gap: "4px 8px",
      // The page underneath stays clickable; only the close button takes the pointer.
      pointerEvents: "none",
      zIndex: "2147483647", maxInlineSize: "min(90vw, 560px)", padding: "10px 16px", borderRadius: "8px",
      background: "#1f2937", color: "#ffffff", font: "600 14px/1.5 system-ui, sans-serif", boxShadow: "0 4px 16px #0005",
    });
    root.append(notice);
    targetDocument.documentElement.append(host);
    setTimeout(() => host.remove(), 12_000);
    return true;
  }

  globalThis.KeyVaultSignInWithContent = { noticeDescriptor, showNotice };
  if (globalThis.chrome?.runtime?.sendMessage && globalThis.document && globalThis.window?.top === globalThis.window) {
    let requested = false;
    const loginField = 'input[type="password"], input[autocomplete~="username"], input[autocomplete~="current-password"], input[autocomplete~="email"]';
    function onLoginInteraction(event) {
      if (requested || !event.isTrusted || !event.composedPath().some(node => node instanceof Element && node.matches(loginField))) return;
      requested = true;
      chrome.runtime.sendMessage({ type: "KV_SIGN_IN_WITH_NOTICE" }).then(response => showNotice(document, response)).catch(() => undefined);
    }
    document.addEventListener("pointerdown", onLoginInteraction, true);
    document.addEventListener("keydown", onLoginInteraction, true);
  }
})();
