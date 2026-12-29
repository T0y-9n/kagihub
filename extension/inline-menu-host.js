(() => {
  if (window.top !== window || globalThis.__keyVaultInlineMenuHostInstalled) return;
  globalThis.__keyVaultInlineMenuHostInstalled = true;
  const runtime = globalThis.chrome?.runtime;
  if (!runtime?.sendMessage) return;

  // English in browsers that are not Japanese (_locales/); the Japanese text is what remains without chrome.i18n.
  const message = (name, japanese) => globalThis.chrome?.i18n?.getMessage?.(name) || japanese;

  const channel = "key-vault-page-ui-v1";
  let current = null;

  function closeCurrent() {
    if (!current) return;
    current.resolveReady?.(false);
    current.observer?.disconnect();
    current.domObserver?.disconnect();
    current.port?.close();
    current.frame.remove();
    current = null;
  }

  const supportsTrackedVisibility = typeof IntersectionObserverEntry !== "undefined" &&
    "isVisible" in IntersectionObserverEntry.prototype;
  let toolbarNotice;

  function showToolbarNotice() {
    if (toolbarNotice?.isConnected) return;
    const host = document.createElement("div");
    const root = host.attachShadow({ mode: "closed" });
    const notice = document.createElement("div");
    notice.setAttribute("role", "status");
    notice.textContent = message("pickFromToolbar", "鍵ハブ: ツールバーの鍵ハブから選んでください");
    Object.assign(notice.style, {
      position: "fixed", insetBlockEnd: "16px", insetInlineStart: "50%", transform: "translateX(-50%)",
      zIndex: "2147483647", maxInlineSize: "min(90vw, 560px)", padding: "10px 16px",
      borderRadius: "8px", background: "#1f2937", color: "#fff", pointerEvents: "none",
      font: "600 14px/1.5 system-ui, sans-serif", boxShadow: "0 4px 16px #0005",
    });
    root.append(notice);
    document.documentElement.append(host);
    toolbarNotice = host;
    window.setTimeout(() => host.remove(), 8000);
  }

  function positionInline(state) {
    if (current !== state || !state.field.isConnected) return closeCurrent();
    const rect = state.field.getBoundingClientRect();
    const width = Math.max(260, Math.min(420, rect.width));
    const left = Math.max(8, Math.min(innerWidth - width - 8, rect.left));
    const below = rect.bottom + 4;
    const top = below + state.height <= innerHeight - 8 ? below : Math.max(8, rect.top - state.height - 4);
    state.frame.style.setProperty("left", `${left}px`, "important");
    state.frame.style.setProperty("top", `${top}px`, "important");
    state.frame.style.setProperty("width", `${width}px`, "important");
    state.frame.style.setProperty("height", `${state.height}px`, "important");
    state.expectedWidth = width;
    state.expectedHeight = state.height;
  }

  function frameIsTopmost(state) {
    if (current !== state || !state.frame.isConnected || document.visibilityState !== "visible" || !state.visible) return false;
    for (let element = state.frame; element; element = element.parentElement) {
      const style = getComputedStyle(element);
      const maskImage = style.maskImage || style.webkitMaskImage || "none";
      const maskBoxImage = style.webkitMaskBoxImage || "none";
      if (style.display === "none" || style.visibility !== "visible" || style.contentVisibility === "hidden" ||
        Number.parseFloat(style.opacity) < 0.99 || style.pointerEvents === "none" || style.filter !== "none" ||
        (style.backdropFilter && style.backdropFilter !== "none") || (style.webkitBackdropFilter && style.webkitBackdropFilter !== "none") ||
        maskImage !== "none" || maskBoxImage !== "none" || style.clipPath !== "none" || style.mixBlendMode !== "normal") return false;
    }
    if (typeof state.frame.checkVisibility === "function" && !state.frame.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    const rect = state.frame.getBoundingClientRect();
    if (rect.width < 1 || rect.height < 1 || rect.left < 0 || rect.top < 0 || rect.right > innerWidth || rect.bottom > innerHeight) return false;
    if (Math.abs(rect.width - state.expectedWidth) > 1 || Math.abs(rect.height - state.expectedHeight) > 1) return false;
    const points = [
      [rect.left + 2, rect.top + 2], [rect.right - 2, rect.top + 2],
      [rect.left + rect.width / 2, rect.top + rect.height / 2],
      [rect.left + 2, rect.bottom - 2], [rect.right - 2, rect.bottom - 2],
    ];
    return points.every(([x, y]) => document.elementFromPoint(x, y) === state.frame);
  }

  function observeVisibility(state) {
    if (supportsTrackedVisibility) {
      state.observer = new IntersectionObserver(entries => {
        const entry = entries.at(-1);
        state.visible = Boolean(entry?.isIntersecting && entry?.isVisible && entry.intersectionRatio >= 0.99);
        state.frame.style.setProperty("pointer-events", state.visible ? "auto" : "none", "important");
      }, { trackVisibility: true, delay: 100, threshold: [0.99] });
      state.observer.observe(state.frame);
      return;
    }
    state.visible = false;
    window.setTimeout(() => {
      if (current !== state) return;
      state.visible = true;
      state.frame.style.setProperty("pointer-events", "auto", "important");
    }, 400);
  }

  function receiveFrameMessage(state, data) {
    if (current !== state || data?.token !== state.token) return;
    if (data.type === "ready") {
      if (data.empty === true) {
        state.resolveReady?.(false);
        return closeCurrent();
      }
      state.height = Math.max(44, Math.min(state.mode === "inline" ? 300 : 320, Number(data.height) || state.height));
      if (state.mode === "inline") positionInline(state);
      else {
        state.frame.style.setProperty("height", `${state.height}px`, "important");
        state.expectedHeight = state.height;
      }
      state.resolveReady?.(true);
      return;
    }
    if (data.type === "close") {
      if (state.mode === "capture" && data.handled !== true) reportCaptureUnavailable(state);
      return closeCurrent();
    }
    if (data.type !== "gate" || typeof data.requestId !== "string") return;
    if (!frameIsTopmost(state)) {
      if (state.mode === "inline") showToolbarNotice();
      state.port?.postMessage({ type: "gate-result", token: state.token, requestId: data.requestId, ok: false });
      return;
    }
    void runtime.sendMessage({ type: "KV_PAGE_UI_GATE", token: state.token }).then(result => {
      if (current !== state) return;
      state.port?.postMessage({ type: "gate-result", token: state.token, requestId: data.requestId,
        ok: result?.ok === true, proof: result?.proof });
    }).catch(() => undefined);
  }

  function reportCaptureUnavailable(state) {
    if (current !== state || state.mode !== "capture" || state.unavailableReported) return;
    state.unavailableReported = true;
    void runtime.sendMessage({ type: "KV_PAGE_UI_UNAVAILABLE", token: state.token }).catch(() => undefined);
  }

  function mount(mode, token, field = null) {
    closeCurrent();
    const frame = document.createElement("iframe");
    frame.src = runtime.getURL(`page-ui.html?mode=${encodeURIComponent(mode)}#${encodeURIComponent(token)}`);
    frame.title = mode === "inline" ? message("frameSuggestions", "鍵ハブの入力候補") : message("frameSave", "鍵ハブの保存確認");
    frame.setAttribute("aria-label", frame.title);
    for (const [property, value] of Object.entries({
      position: "fixed", zIndex: "2147483647", border: "0", background: "transparent",
      colorScheme: "light", pointerEvents: "none",
    })) frame.style.setProperty(property.replace(/[A-Z]/gu, match => `-${match.toLowerCase()}`), value, "important");
    let resolveReady;
    const ready = new Promise(resolve => { resolveReady = resolve; });
    const state = { mode, token, field, frame, height: mode === "inline" ? 64 : 190, expectedWidth: 0, expectedHeight: 0,
      visible: false, observer: null,
      domObserver: null, port: null, ready, resolveReady, unavailableReported: false };
    current = state;
    // The iframe element lives in the page's DOM, so the page can re-navigate it. Hand the port only to a
    // document of the extension's own origin, and close the menu if the frame loads anything after that.
    // frame.src carries the per-session dynamic id; the loaded document's origin is the fixed extension id.
    const extensionUrl = new URL(runtime.getURL("/"));
    const extensionOrigin = `${extensionUrl.protocol}//${extensionUrl.host}`;
    frame.addEventListener("load", () => {
      if (current !== state || !frame.contentWindow) return;
      if (state.port) {
        reportCaptureUnavailable(state);
        closeCurrent();
        return;
      }
      const ports = new MessageChannel();
      state.port = ports.port1;
      state.port.onmessage = event => receiveFrameMessage(state, event.data);
      state.port.start();
      frame.contentWindow.postMessage({ channel, type: "connect", token }, extensionOrigin, [ports.port2]);
    });
    if (mode === "capture") {
      frame.style.setProperty("right", "16px", "important");
      frame.style.setProperty("top", "16px", "important");
      frame.style.setProperty("width", "min(440px, calc(100vw - 32px))", "important");
      frame.style.setProperty("height", `${state.height}px`, "important");
    } else positionInline(state);
    document.documentElement.append(frame);
    if (mode === "capture") {
      state.expectedWidth = frame.getBoundingClientRect().width;
      state.expectedHeight = state.height;
    }
    state.domObserver = new MutationObserver(() => {
      if (current === state && !frame.isConnected) {
        reportCaptureUnavailable(state);
        closeCurrent();
      }
    });
    state.domObserver.observe(document.documentElement, { childList: true, subtree: true });
    observeVisibility(state);
    return state;
  }

  const autocompleteTokens = field => String(field.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/u);
  const usable = field => globalThis.__keyVaultLoginFieldDetection?.isUsable?.(field) === true;
  const SENSITIVE_NON_PASSWORD = /(?:one.?time|otp|totp|verification|verify|2fa|mfa|security.?code|ワンタイム|使い捨て(?:の)?(?:確認|認証)?(?:コード|パスワード)|一時(?:的)?(?:な)?(?:確認|認証)?コード|(?:確認|認証)コード)/iu;
  const OLD_PASSWORD = /(?:current|old|previous|existing|現在|旧|今まで|従来).{0,12}(?:password|passcode|pin|パスワード|暗証|合言葉)|(?:password|passcode|pin|パスワード|暗証|合言葉).{0,12}(?:current|old|previous|existing|現在|旧|今まで|従来)/iu;
  const NEW_PASSWORD = /(?:new|confirm|confirmation|repeat|retype|again|signup|sign.?up|register|registration|新しい|新規|確認|もう一度|再入力)/iu;

  function passwordFieldText(field) {
    const labels = field.labels ? [...field.labels].map(label => label.textContent ?? "") : [];
    return [field.name, field.id, field.placeholder, field.getAttribute("aria-label"), ...labels].filter(Boolean).join(" ");
  }

  /** True when one usable password input is a new-password or confirmation field, with or without autocomplete hints. */
  function isNewPasswordField(field) {
    if (!(field instanceof HTMLInputElement) || field.type !== "password" || !usable(field)) return false;
    const tokens = autocompleteTokens(field);
    if (tokens.includes("current-password") || tokens.includes("one-time-code")) return false;
    const text = passwordFieldText(field);
    if (SENSITIVE_NON_PASSWORD.test(text) || OLD_PASSWORD.test(text)) return false;
    if (tokens.includes("new-password") || NEW_PASSWORD.test(text)) return true;

    const scope = field.form ?? field.closest('fieldset, [role="form"], dialog, section, article, main') ?? document;
    const unmarked = [...scope.querySelectorAll('input[type="password"]')].filter(input => {
      if (!usable(input)) return false;
      const inputTokens = autocompleteTokens(input);
      const inputText = passwordFieldText(input);
      return !inputTokens.includes("current-password") && !inputTokens.includes("one-time-code") &&
        !inputTokens.includes("new-password") && !SENSITIVE_NON_PASSWORD.test(inputText) && !OLD_PASSWORD.test(inputText);
    });
    const index = unmarked.indexOf(field);
    return unmarked.length === 2 ? index >= 0 : unmarked.length === 3 && index >= 1;
  }

  /** The new-password fields of the form `field` belongs to (the field itself and its confirmation). */
  function newPasswordFields(field) {
    const scope = field.form ?? field.closest("form") ?? document;
    return [...scope.querySelectorAll('input[type="password"]')].filter(isNewPasswordField);
  }

  /** The account name typed next to a sign-up form, read only to label the saved candidate. */
  function accountName(field) {
    const scope = field.form ?? field.closest("form") ?? document;
    const inputs = [...scope.querySelectorAll("input")].filter(input => usable(input) && ["text", "email", "tel"].includes(input.type));
    const named = inputs.filter(input => autocompleteTokens(input).includes("username"));
    const emails = inputs.filter(input => input.type === "email");
    const pick = named.length === 1 ? named[0]
      : named.length === 0 ? (emails.length === 1 ? emails[0] : inputs.length === 1 ? inputs[0] : null) : null;
    return String(pick?.value ?? "").slice(0, 512);
  }

  function setFieldValue(input, value) {
    // Not marked as autofilled: the capture script must still see a submission of this value.
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    input.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  }

  async function openForField(field) {
    if (current?.mode === "capture") return;
    if (isNewPasswordField(field)) {
      const form = field.form;
      const integerAttribute = (element, name) => {
        const value = Number(element?.getAttribute(name));
        return Number.isSafeInteger(value) && value > 0 ? value : undefined;
      };
      const result = await runtime.sendMessage({ type: "KV_PAGE_UI_OPEN", newPassword: true,
        passwordRules: (field.getAttribute("passwordrules") || form?.getAttribute("passwordrules") || "").slice(0, 2048),
        minimumLength: Math.max(integerAttribute(field, "minlength") ?? 0, integerAttribute(form, "minlength") ?? 0) || undefined,
        maximumLength: Math.min(integerAttribute(field, "maxlength") ?? Number.POSITIVE_INFINITY,
          integerAttribute(form, "maxlength") ?? Number.POSITIVE_INFINITY),
        pattern: (field.getAttribute("pattern") || form?.getAttribute("pattern") || "").slice(0, 512),
      }).catch(() => null);
      if (result?.ok !== true || typeof result.token !== "string" || document.activeElement !== field) return;
      if (!supportsTrackedVisibility) return showToolbarNotice();
      mount("inline", result.token, field).newPassword = true;
      return;
    }
    const detection = globalThis.__keyVaultLoginFieldDetection?.detectStandardLoginForm?.();
    if (!detection?.ok || (field !== detection.usernameField && field !== detection.passwordField)) return;
    const result = await runtime.sendMessage({ type: "KV_PAGE_UI_OPEN" }).catch(() => null);
    if (result?.ok !== true || typeof result.token !== "string" || document.activeElement !== field) return;
    if (!supportsTrackedVisibility) return showToolbarNotice();
    mount("inline", result.token, field);
  }

  document.addEventListener("focusin", event => {
    if (event.target instanceof HTMLInputElement) void openForField(event.target);
  }, true);
  document.addEventListener("focusout", event => {
    if (!current || current.mode !== "inline" || event.target !== current.field) return;
    window.setTimeout(() => {
      if (current && document.activeElement !== current.frame && document.activeElement !== current.field) closeCurrent();
    });
  }, true);
  document.addEventListener("pointerdown", event => {
    if (current?.mode === "inline" && event.target !== current.field && event.target !== current.frame) closeCurrent();
  }, true);
  document.addEventListener("keydown", event => {
    if (!current || !event.isTrusted) return;
    if (event.key === "Escape") {
      event.stopPropagation();
      closeCurrent();
    } else if (current.mode === "inline" && event.target === current.field && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
      event.preventDefault();
      current.port?.postMessage({ type: "move", token: current.token, direction: event.key === "ArrowDown" ? 1 : -1 });
    }
  }, true);
  addEventListener("scroll", () => { if (current?.mode === "inline") positionInline(current); }, true);
  addEventListener("resize", () => { if (current?.mode === "inline") positionInline(current); });

  addEventListener("pagehide", () => { if (current?.mode === "capture") reportCaptureUnavailable(current); });

  runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (sender.id === runtime.id && (request?.type === "KV_PAGE_UI_FILL_NEW_PASSWORD" || request?.type === "KV_PAGE_UI_CLEAR_NEW_PASSWORD")) {
      const state = current;
      if (!state?.newPassword || state.token !== request.token || typeof request.password !== "string" || !state.field.isConnected) {
        sendResponse({ ok: false });
        return false;
      }
      const fields = newPasswordFields(state.field);
      if (request.type === "KV_PAGE_UI_CLEAR_NEW_PASSWORD") {
        for (const input of fields) if (input.value === request.password) setFieldValue(input, "");
        sendResponse({ ok: true });
        return false;
      }
      if (!fields.includes(state.field)) {
        sendResponse({ ok: false });
        return false;
      }
      for (const input of fields) setFieldValue(input, request.password);
      sendResponse({ ok: true, username: accountName(state.field) });
      return false;
    }
    if (sender.id !== runtime.id || request?.type !== "KV_PAGE_UI_CAPTURE" || typeof request.token !== "string") return false;
    const state = mount("capture", request.token);
    void state.ready.then(async ready => {
      await new Promise(resolve => setTimeout(resolve, 50));
      sendResponse({ ok: ready && current === state && state.frame.isConnected });
    });
    return true;
  });
})();
