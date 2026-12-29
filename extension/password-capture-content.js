(() => {
if (window.top !== window || globalThis.__keyVaultPasswordCaptureListenerInstalled) return;
  const selectPasswordSubmission = globalThis.__keyVaultPasswordCaptureFields?.selectPasswordSubmission;
  const readSelectedPasswordSubmission = globalThis.__keyVaultPasswordCaptureFields?.readSelectedPasswordSubmission;
  const afterNativeFormSubmission = globalThis.__keyVaultPasswordCaptureFields?.afterNativeFormSubmission;
  const sameOriginPost = globalThis.__keyVaultPasswordCaptureFields?.sameOriginPost;
  const failure = globalThis.__keyVaultPasswordCaptureFeedback?.failure;
  const extensionRuntime = globalThis.chrome?.runtime;
  if (typeof selectPasswordSubmission !== "function" || typeof readSelectedPasswordSubmission !== "function" ||
    typeof afterNativeFormSubmission !== "function" || typeof sameOriginPost !== "function" || typeof failure !== "function" ||
    typeof extensionRuntime?.sendMessage !== "function") return;
  globalThis.__keyVaultPasswordCaptureListenerInstalled = true;

  // English in browsers that are not Japanese (_locales/); the Japanese text is what remains without chrome.i18n.
  const message = (name, japanese) => globalThis.chrome?.i18n?.getMessage?.(name) || japanese;
  const recentSubmissions = new WeakMap();
  const autofilledFields = globalThis.__keyVaultAutofilledFields ??= new WeakSet();
  let consented = false;
  let consentExpiresAt = 0;
  let consentChanges = 0;

  function showCaptureNotice(text, noticeId) {
    if (typeof noticeId !== "string" || !/^[A-Za-z0-9-]{1,128}$/u.test(noticeId) || !document.documentElement) return false;
    const id = `__keyVaultPasswordCaptureNotice-${noticeId}`;
    if (document.getElementById(id)) return false;
    const host = document.createElement("div");
    host.id = id;
    for (const [property, value] of Object.entries({
      all: "initial", position: "fixed", right: "16px", bottom: "16px", zIndex: "2147483647",
    })) host.style.setProperty(property, value, "important");
    const shadow = host.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; color: #172033; font: 14px/1.45 system-ui, sans-serif; }
      section { box-sizing: border-box; display: flex; align-items: start; gap: 16px; max-width: 440px;
        padding: 16px; border: 1px solid #d4d9e2; border-radius: 10px; background: #fff;
        box-shadow: 0 8px 28px rgb(0 0 0 / 22%); }
      p { margin: 0; }
      button { flex: none; border: 0; padding: 4px 8px; color: #163d73; background: transparent;
        font: inherit; text-decoration: underline; cursor: pointer; }
      button:focus-visible { outline: 2px solid #163d73; outline-offset: 2px; }
    `;
    const region = document.createElement("section");
    region.setAttribute("role", "status");
    region.setAttribute("aria-live", "polite");
    const notice = document.createElement("p");
    notice.textContent = `${message("brandName", "鍵ハブ")}: ${text}`;
    const dismiss = document.createElement("button");
    dismiss.type = "button";
    dismiss.textContent = message("close", "閉じる");
    dismiss.setAttribute("aria-label", message("closeNotice", "鍵ハブの通知を閉じる"));
    dismiss.addEventListener("click", () => host.remove(), { once: true });
    region.append(notice, dismiss);
    shadow.append(style, region);
    document.documentElement.append(host);
    window.setTimeout(() => host.remove(), 12_000);
    return true;
  }

  function presentFailureNotice(message, noticeId, acknowledge) {
    if (!showCaptureNotice(message, noticeId) || !acknowledge) return;
    window.setTimeout(() => {
      void extensionRuntime.sendMessage({ type: "KV_PASSWORD_CAPTURE_FAILURE_NOTICE_ACK", noticeId })
        .catch(() => undefined);
    }, 1_200);
  }

  function requestPendingCaptureFailureNotice() {
    void extensionRuntime.sendMessage({ type: "KV_PASSWORD_CAPTURE_FAILURE_NOTICE" }).then(result => {
      if (result?.ok === true && typeof result.noticeId === "string" && typeof result.message === "string" && result.message) {
        presentFailureNotice(result.message, result.noticeId, true);
      }
    }).catch(() => undefined);
  }

  extensionRuntime.onMessage.addListener((request, sender) => {
    if (sender.id === extensionRuntime.id && request?.type === "KV_PASSWORD_CAPTURE_FAILURE_NOTICE_AVAILABLE") {
      requestPendingCaptureFailureNotice();
    }
  });
  // The script starts with the document; the notice needs the page's root element.
  if (document.documentElement) requestPendingCaptureFailureNotice();
  else document.addEventListener("readystatechange", requestPendingCaptureFailureNotice, { once: true });

  const consentRequest = consentChanges;
  void extensionRuntime.sendMessage({ type: "KV_PASSWORD_CAPTURE_CONSENT_STATUS" }).then(result => {
    // A consent change that arrived while asking is newer than this answer.
    if (consentRequest !== consentChanges || result?.ok !== true || result.origin !== location.origin ||
      typeof result.enabled !== "boolean" || !Number.isFinite(result.expiresAt)) return;
    consented = result.enabled;
    consentExpiresAt = result.enabled ? result.expiresAt : 0;
  }).catch(() => undefined);

  function hasConsent() {
    if (consented && consentExpiresAt > Date.now()) return true;
    consented = false;
    return false;
  }

  chrome.runtime.onMessage.addListener((request, sender) => {
    if (sender.id === chrome.runtime.id && request?.type === "KV_PASSWORD_CAPTURE_CONSENT" &&
      request.origin === location.origin && typeof request.enabled === "boolean" && Number.isFinite(request.expiresAt)) {
      consentChanges += 1;
      consented = request.enabled;
      consentExpiresAt = request.enabled ? request.expiresAt : 0;
    }
  });
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.passwordCaptureOrigins &&
      (!Array.isArray(changes.passwordCaptureOrigins.newValue) || !changes.passwordCaptureOrigins.newValue.includes(location.origin))) {
      consentChanges += 1;
      consented = false;
    }
  });

  document.addEventListener("input", (event) => {
    if (event.isTrusted && event.target instanceof HTMLInputElement) autofilledFields.delete(event.target);
  }, true);

  function isVisible(field) {
    const rect = field.getBoundingClientRect();
    const style = getComputedStyle(field);
    return rect.width > 0 && rect.height > 0 && rect.bottom > 0 && rect.right > 0 &&
      rect.top < innerHeight && rect.left < innerWidth && style.display !== "none" &&
      style.visibility !== "hidden" && Number(style.opacity) > 0;
  }

  function formFields(form) {
    return [...form.elements].filter(field => field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement);
  }

  function fieldDetails(fields) {
    return fields.map((field, order) => ({
      type: field instanceof HTMLTextAreaElement ? "text" : (field.getAttribute("type") || "text").toLowerCase(),
      name: field.getAttribute("name") || "",
      autocomplete: field.getAttribute("autocomplete") || "",
      id: field.id || "",
      label: (field.labels?.[0]?.textContent || field.getAttribute("aria-label") || "").trim().slice(0, 128),
      placeholder: field.getAttribute("placeholder") || "",
      visible: isVisible(field),
      disabled: field.matches(':disabled'),
      readOnly: field.readOnly,
      autofilled: autofilledFields.has(field),
      order,
    }));
  }

  document.addEventListener("submit", (event) => {
    if (!event.isTrusted || !hasConsent() || document.visibilityState !== "visible" || location.protocol !== "https:" ||
      !(event.target instanceof HTMLFormElement) || !sameOriginPost(event.target, event.submitter, location.href)) return;
    const form = event.target;
    const now = Date.now();
    if (now - (recentSubmissions.get(form) ?? 0) < 1500) return;
    if (!hasConsent()) return;
    const associatedFields = formFields(form);
    const fields = fieldDetails(associatedFields);
    const selected = selectPasswordSubmission(fields);
    if (!selected) return;
    const selectedFieldNames = [
      ...selected.passwordIndexes.map(index => fields[index]?.name),
      ...(selected.usernameIndex === null ? [] : [fields[selected.usernameIndex]?.name]),
    ];
    afterNativeFormSubmission(event, selectedFieldNames, submittedFormData => {
      if (event.defaultPrevented || document.visibilityState !== "visible" || location.protocol !== "https:" ||
        !sameOriginPost(form, event.submitter, location.href) || !hasConsent()) return;
      const values = readSelectedPasswordSubmission(fields, selected, submittedFormData);
      if (!values) return;
      recentSubmissions.set(form, now);
      void extensionRuntime.sendMessage({
        type: "KV_PASSWORD_CAPTURE_CANDIDATE",
        ...values,
        capturedAt: now,
      }).then(result => {
        const notice = failure(result);
        if (notice) {
          const noticeId = typeof result.failureNoticeId === "string" ? result.failureNoticeId : crypto.randomUUID();
          presentFailureNotice(notice.message, noticeId, result.failureNoticeStored === true);
        }
      }).catch(() => undefined);
    });
  }, true);
})();
