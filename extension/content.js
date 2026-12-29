if (!globalThis.__keyVaultFillListenerInstalled) {
  globalThis.__keyVaultFillListenerInstalled = true;
  let macroExecution = null;
  const autofilledFields = globalThis.__keyVaultAutofilledFields ??= new WeakSet();
  // Inputs filled from an additional vault field (PIN, confirmation number, ...) are not ID/password
  // candidates any more.
  const claimedFields = globalThis.__keyVaultClaimedFields ??= new WeakSet();
  const unclaimed = (field) => !claimedFields.has(field);

  document.addEventListener("input", (event) => {
    if (event.isTrusted && (event.target instanceof HTMLInputElement || event.target instanceof HTMLTextAreaElement)) {
      autofilledFields.delete(event.target);
    }
  }, true);

  const setNativeValue = (element, value) => {
    const prototype = element instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(prototype, "value")?.set;
    setter?.call(element, value);
    autofilledFields.add(element);
    element.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    element.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  };

  const isUsable = (element) => {
    const rect = element.getBoundingClientRect();
    const style = getComputedStyle(element);
    return !element.disabled && !element.readOnly && rect.width > 0 && rect.height > 0 &&
      rect.bottom > 0 && rect.right > 0 && rect.top < innerHeight && rect.left < innerWidth &&
      style.display !== "none" && style.visibility !== "hidden" && Number(style.opacity) > 0;
  };

  // Scrolling can bring the box into view; a box parked at a negative page position can never be shown.
  const withinPage = (rect, scrollX, scrollY) => {
    return rect.right + scrollX > 0 && rect.bottom + scrollY > 0;
  };

  const isReachable = (element) => {
    const rect = element.getBoundingClientRect();
    const style = getComputedStyle(element);
    return !element.disabled && !element.readOnly && rect.width > 0 && rect.height > 0 && withinPage(rect, scrollX, scrollY) &&
      style.display !== "none" && style.visibility !== "hidden" && Number(style.opacity) > 0;
  };

  const preferOnScreen = (fields, onScreen) => {
    const shown = fields.filter(onScreen);
    return shown.length ? shown : fields;
  };

  const queryUsable = (root, selector) => preferOnScreen([...root.querySelectorAll(selector)].filter(isReachable), isUsable);

  const USERNAME_SELECTORS = ['input[autocomplete~="username"]', 'input[type="email"]', 'input[name*="user" i]', 'input[name*="email" i]', 'input[type="text"]'];

  const notAnId = (field) => field.type === "search" || field.getAttribute("role") === "searchbox" || field.autocomplete === "one-time-code" ||
    Boolean(field.closest('[role="search"]')) ||
    /(?:^|[^a-z])(?:q|query|search|keyword)(?![a-z])|otp|one.?time|verification.?code|検索/iu.test(
      `${field.name} ${field.id} ${field.getAttribute("placeholder") ?? ""} ${field.getAttribute("aria-label") ?? ""}`);

  const usernameRows = (root, find, passwordField = null) => {
    const rows = [];
    USERNAME_SELECTORS.forEach((selector, rank) => {
      for (const field of find(root, selector).filter(unclaimed)) {
        if (rows.some((row) => row.field === field)) continue;
        rows.push({ field, rank, active: field === document.activeElement, search: notAnId(field),
          beforePassword: Boolean(passwordField && field.compareDocumentPosition(passwordField) & Node.DOCUMENT_POSITION_FOLLOWING) });
      }
    });
    return rows;
  };

  // Which row takes the ID beside a password box. Without a form the whole page is searched, so a plain text
  // box counts only when it comes before the password, and the closest one wins.
  const pickUsername = (rows, inForm) => {
    const active = rows.findIndex((row) => row.active);
    if (active >= 0) return active;
    const open = rows.filter((row) => !row.search && (inForm || row.rank < 4 || row.beforePassword));
    if (!open.length) return -1;
    const rank = Math.min(...open.map((row) => row.rank));
    const same = open.filter((row) => row.rank === rank);
    return rows.indexOf(!inForm && rank === 4 ? same.at(-1) : same[0]);
  };

  // A page that asks for the ID first has no password box to go by, so only a single, clearly named box is taken.
  const pickLoneUsername = (rows) => {
    const open = rows.filter((row) => !row.search && row.rank < 4);
    const active = open.find((row) => row.active);
    if (active) return rows.indexOf(active);
    if (!open.length) return -1;
    const rank = Math.min(...open.map((row) => row.rank));
    const same = open.filter((row) => row.rank === rank);
    return same.length === 1 ? rows.indexOf(same[0]) : -1;
  };

  const detectStandardLoginForm = () => {
    const allPasswords = queryUsable(document, 'input[type="password"]').filter(unclaimed);
    const active = document.activeElement instanceof HTMLInputElement && isUsable(document.activeElement) ? document.activeElement : null;
    let passwordField = active?.type === "password" && unclaimed(active) ? active : null;
    if (!passwordField && active) {
      const activeScope = active.form ?? active.closest("form");
      if (activeScope) {
        const scopedPasswords = queryUsable(activeScope, 'input[type="password"]').filter(unclaimed);
        if (scopedPasswords.length === 1) passwordField = scopedPasswords[0];
        else if (scopedPasswords.length > 1) return { ok: false, error: "AMBIGUOUS_FORM" };
      }
    }
    if (!passwordField) {
      if (allPasswords.length === 0) return { ok: false, error: "PASSWORD_FIELD_NOT_FOUND" };
      if (allPasswords.length !== 1) return { ok: false, error: "AMBIGUOUS_FORM" };
      passwordField = allPasswords[0];
    }
    const scope = passwordField.form ?? passwordField.closest("form") ?? document;
    const ignoredUsernameField = (field) => field === passwordField || claimedFields.has(field) || field.autocomplete === "one-time-code" || /(?:otp|totp|one.?time|verification.?code)/iu.test(`${field.name} ${field.id}`);
    const selectorGroups = [
      'input[autocomplete~="username"]',
      'input[type="email"]',
      'input[name*="user" i], input[name*="email" i], input[id*="user" i], input[id*="email" i]',
      'input[type="text"]',
    ];
    let usernameField = null;
    let usernameCandidateCount = 0;
    for (const selector of selectorGroups) {
      const matches = [...new Set(queryUsable(scope, selector))].filter((field) => !ignoredUsernameField(field));
      usernameCandidateCount = Math.max(usernameCandidateCount, matches.length);
      if (active && matches.includes(active)) { usernameField = active; break; }
      if (matches.length === 1) { usernameField = matches[0]; break; }
      if (matches.length > 1) return { ok: false, error: "AMBIGUOUS_FORM" };
    }
    return { ok: true, passwordField, usernameField, structure: { formCount: queryUsable(document, "form").length, passwordFieldCount: allPasswords.length, usernameCandidateCount } };
  };
  globalThis.__keyVaultLoginFieldDetection = { detectStandardLoginForm, isUsable };

  const macroFallback = (error) => ({
    ok: false,
    error: "AUTO_TYPE_RULE_REQUIRED",
    fallback: {
      kind: "saved-declarative-macro",
      available: false,
      reason: error,
      structureVersion: 1,
      secretValuesIncluded: false,
    },
  });

  // One-time-code fields are Auto-Type targets only through {TOTP}; USERNAME/PASSWORD never land in them.
  const isOtpInput = (field) => field.autocomplete === "one-time-code" ||
    /(?:otp|totp|one.?time|verification.?code|mfa|2fa|authenticator)/iu.test(`${field.name} ${field.id} ${field.getAttribute("aria-label") ?? ""} ${field.placeholder ?? ""}`);
  const isCredentialInput = (field, purpose = null) => {
    if (!(field instanceof HTMLInputElement) || !isUsable(field)) return false;
    const type = (field.getAttribute("type") || "text").toLowerCase();
    const otp = isOtpInput(field);
    if (purpose === "totp") return otp && ["text", "tel", "number", "password", "search"].includes(type);
    // {S:label} (PIN, customer number, ...): any plain text-like box that is not a one-time-code box.
    if (purpose === "extra") return !otp && ["text", "tel", "number", "password", "search"].includes(type);
    if (otp) return purpose === null && ["text", "tel", "number", "password", "search"].includes(type);
    if (purpose === "password") return type === "password";
    if (purpose === "username") return ["text", "email", "tel", "url", "search"].includes(type);
    return type === "password" || ["text", "email", "tel", "url", "search"].includes(type);
  };
  const MACRO_PURPOSES = ["username", "password", "totp", "extra"];

  const prepareMacro = (executionId, firstPurpose) => {
    if (document.visibilityState !== "visible" || typeof executionId !== "string" || !MACRO_PURPOSES.includes(firstPurpose)) return { ok: false, error: "INACTIVE_DOCUMENT" };
    const active = isCredentialInput(document.activeElement, firstPurpose) ? document.activeElement : null;
    let scope = active?.form ?? active?.closest("form") ?? null;
    let start = active;
    if (!start) {
      const forms = queryUsable(document, "form").filter((form) => queryUsable(form, "input").some((field) => isCredentialInput(field)));
      if (forms.length > 1) return { ok: false, error: "AMBIGUOUS_FORM" };
      // Multi-stage SPA logins often render one field without a <form>; accept the document scope only when it is unambiguous.
      scope = forms[0] ?? document;
      const candidates = queryUsable(scope, "input").filter((field) => isCredentialInput(field, firstPurpose));
      if (candidates.length !== 1) return { ok: false, error: "AMBIGUOUS_START_FIELD" };
      start = candidates[0];
    }
    scope ??= document;
    start.focus({ preventScroll: true });
    if (document.activeElement !== start) return { ok: false, error: "FIELD_NOT_FOCUSABLE" };
    macroExecution = { executionId, scope, current: start };
    return { ok: true };
  };

  const runMacroStep = (request) => {
    if (!macroExecution || macroExecution.executionId !== request.executionId) return { ok: false, error: "MACRO_NOT_PREPARED" };
    if (document.visibilityState !== "visible" || document.activeElement !== macroExecution.current || !isUsable(macroExecution.current)) return { ok: false, error: "FOCUS_CHANGED" };
    const step = request.step;
    if (!step || typeof step !== "object" || Array.isArray(step)) return { ok: false, error: "INVALID_STEP" };
    if (step.type === "insert") {
      const keys = step.purpose === "extra" ? 3 : 2;
      if (Object.keys(step).length !== keys || !MACRO_PURPOSES.includes(step.purpose) || (step.purpose === "extra" && typeof step.label !== "string") ||
          !isCredentialInput(macroExecution.current, step.purpose)) return { ok: false, error: "FIELD_TYPE_MISMATCH" };
      const maximum = step.purpose === "password" ? 10000 : step.purpose === "totp" ? 8 : 2000;
      if (typeof request.value !== "string" || request.value.length > maximum ||
          (step.purpose === "totp" && !/^(?:[0-9]{6,8}|[23456789BCDFGHJKMNPQRTVWXY]{5})$/u.test(request.value))) return { ok: false, error: "INVALID_VALUE" };
      setNativeValue(macroExecution.current, request.value);
    } else if (step.type === "submit") {
      // Reached only after the human confirmed this exact stage in the extension popup.
      if (Object.keys(step).length !== 2 || !["enter", "next"].includes(step.mode) || request.confirmed !== true) return { ok: false, error: "SUBMIT_NOT_CONFIRMED" };
      const current = macroExecution.current;
      const form = current.form ?? current.closest("form");
      if (step.mode === "enter") {
        const init = { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true, composed: true };
        const proceed = current.dispatchEvent(new KeyboardEvent("keydown", init));
        if (proceed) current.dispatchEvent(new KeyboardEvent("keypress", init));
        current.dispatchEvent(new KeyboardEvent("keyup", init));
        if (proceed && form) form.requestSubmit();
      } else {
        // Only an explicit submit control (or the form's own requestSubmit) may act as {NEXT}: a lone type-less <button>
        // outside a form (Cancel, Help, ...) is never clicked on the user's behalf.
        const buttons = queryUsable(form ?? macroExecution.scope, 'button[type="submit" i], input[type="submit" i]');
        if (buttons.length > 1) return { ok: false, error: "SUBMIT_TARGET_AMBIGUOUS" };
        if (buttons.length === 1) buttons[0].click();
        else if (form) form.requestSubmit();
        else return { ok: false, error: "NEXT_TARGET_NOT_FOUND" };
      }
    } else if (step.type === "tab") {
      if (Object.keys(step).length !== 1) return { ok: false, error: "INVALID_STEP" };
      const fields = queryUsable(macroExecution.scope, "input").filter((field) => isCredentialInput(field));
      const currentIndex = fields.indexOf(macroExecution.current);
      if (currentIndex < 0 || currentIndex + 1 >= fields.length) return { ok: false, error: "TAB_TARGET_NOT_FOUND" };
      const next = fields[currentIndex + 1];
      next.focus({ preventScroll: true });
      if (document.activeElement !== next) return { ok: false, error: "FIELD_NOT_FOCUSABLE" };
      macroExecution.current = next;
    } else return { ok: false, error: "UNSUPPORTED_STEP" };
    if (request.final === true) macroExecution = null;
    return { ok: true };
  };

  // ---- Additional fields (PIN, confirmation number, digit challenges) ----
  // Only headings leave the page: the worker (extra-fields.js) decides which input gets which field and sends
  // back one value per input. A digit challenge box receives the single requested digit, never the whole
  // number.
  let extraProbe = null;
  const EXTRA_INPUT_TYPES = ["text", "password", "tel", "number", "search"];
  const textOf = (element) => (element?.textContent ?? "").replace(/\s+/gu, " ").trim();
  const isExtraCandidate = (field) => field instanceof HTMLInputElement && isUsable(field) &&
    EXTRA_INPUT_TYPES.includes((field.getAttribute("type") || "text").toLowerCase()) && !isOtpInput(field);
  const ownHeading = (field) => [
    ...[...(field.labels ?? [])].map(textOf),
    field.getAttribute("aria-label"),
    ...(field.getAttribute("aria-labelledby") ?? "").split(/\s+/u).filter(Boolean).map((id) => textOf(document.getElementById(id))),
    field.getAttribute("placeholder"), field.getAttribute("title"), field.getAttribute("name"), field.id,
  ].filter(Boolean).join(" ").slice(0, 300);
  // The row around one input (table row, list item, <dt>/<dd> pair); empty when the row holds other inputs too.
  const nearHeading = (field, candidates) => {
    const row = field.closest("tr, li, p, label, dd") ?? field.parentElement;
    if (!row || candidates.filter((other) => row.contains(other)).length !== 1) return "";
    const lead = row.tagName === "DD" ? `${textOf(row.previousElementSibling)} ` : "";
    return `${lead}${textOf(row)}`.slice(0, 200);
  };
  const describeExtraInputs = () => {
    const candidates = [...document.querySelectorAll("input")].filter(isExtraCandidate);
    const groups = new Map();
    const inputs = candidates.map((field) => {
      let container = field.parentElement;
      while (container && container !== document.body && candidates.filter((other) => container.contains(other)).length < 2) container = container.parentElement;
      let group = null;
      if (container && container !== document.body) {
        const members = candidates.filter((other) => container.contains(other));
        if (!groups.has(container)) groups.set(container, groups.size);
        group = { id: groups.get(container), text: textOf(container).slice(0, 400), count: members.length, order: members.indexOf(field) };
      }
      return { own: ownHeading(field), near: nearHeading(field, candidates), group };
    });
    extraProbe = { id: crypto.randomUUID(), fields: candidates };
    return { ok: true, probeId: extraProbe.id, inputs };
  };
  const fillExtraInputs = (request) => {
    if (!extraProbe || request.probeId !== extraProbe.id || !Array.isArray(request.fills)) return { ok: false, error: "PROBE_EXPIRED" };
    const { fields } = extraProbe;
    extraProbe = null;
    let filled = 0;
    for (const fill of request.fills) {
      const field = fields[fill?.index];
      if (!field || !isExtraCandidate(field) || typeof fill.value !== "string" || fill.value.length > 2000) return { ok: false, error: "INVALID_VALUE", filled };
      setNativeValue(field, fill.value);
      claimedFields.add(field);
      filled += 1;
    }
    // Digit challenge boxes left empty still never become the password field.
    for (const index of Array.isArray(request.block) ? request.block : []) if (fields[index]) claimedFields.add(fields[index]);
    return { ok: true, filled };
  };

  // ---- Recording mode (structure only: which kind of field, in what order, Tab/Enter/submit, document changes) ----
  // The worker turns these events into the Auto-Type DSL (auto-type-record.js). A typed character is never read:
  // the listeners look at the focused element's attributes and the key *kind* (Enter/Tab), nothing else.
  let recorder = null;
  let suggestionObserver = null;
  const fieldDescriptor = (field) => ({
    type: (field.getAttribute("type") || "text").toLowerCase(),
    autocomplete: field.getAttribute("autocomplete") ?? "",
    name: field.getAttribute("name") ?? "",
    id: field.id ?? "",
    label: (field.labels?.[0]?.textContent ?? field.getAttribute("aria-label") ?? "").trim().slice(0, 64),
    placeholder: field.getAttribute("placeholder") ?? "",
    inputmode: field.getAttribute("inputmode") ?? "",
  });
  const hasCredentialFields = () => queryUsable(document, "input").some((field) => isCredentialInput(field));
  const reportRecordEvent = (event) => {
    if (!recorder) return;
    chrome.runtime.sendMessage({ type: "KV_RECORD_EVENT", recordId: recorder.recordId, event }).catch(() => undefined);
  };
  const recorderListeners = {
    focusin: (event) => {
      if (!isCredentialInput(event.target)) return;
      recorder.typedSinceFocus = false;
      reportRecordEvent({ kind: "focus", field: fieldDescriptor(event.target) });
    },
    input: (event) => {
      // One "something was typed" per focus; the extension's own fill (macroExecution) is not a human step.
      if (macroExecution || recorder.typedSinceFocus || !isCredentialInput(event.target)) return;
      recorder.typedSinceFocus = true;
      reportRecordEvent({ kind: "input" });
    },
    keydown: (event) => {
      if (!isCredentialInput(event.target)) return;
      if (event.key === "Enter") reportRecordEvent({ kind: "enter" });
      else if (event.key === "Tab") reportRecordEvent({ kind: "tab" });
    },
    click: (event) => {
      const control = event.target instanceof Element ? event.target.closest('button, input[type="submit" i]') : null;
      if (!control || !(control.form ?? control.closest("form"))) return;
      if ((control.getAttribute("type") ?? "submit").toLowerCase() === "submit") reportRecordEvent({ kind: "submit" });
    },
    submit: () => reportRecordEvent({ kind: "submit" }),
  };
  const stopRecorder = () => {
    if (!recorder) return;
    for (const [name, listener] of Object.entries(recorderListeners)) document.removeEventListener(name, listener, true);
    recorder = null;
  };
  const startRecorder = (recordId) => {
    if (typeof recordId !== "string" || document.visibilityState !== "visible") return { ok: false, error: "INACTIVE_DOCUMENT" };
    stopRecorder();
    recorder = { recordId, typedSinceFocus: false };
    for (const [name, listener] of Object.entries(recorderListeners)) document.addEventListener(name, listener, true);
    // A field already focused when the recorder attaches (autofocus, or focused before a new document was noticed) counts.
    if (isCredentialInput(document.activeElement)) reportRecordEvent({ kind: "focus", field: fieldDescriptor(document.activeElement) });
    return { ok: true, hasCredentialFields: hasCredentialFields() };
  };
  // Suggestion only: the first human key press in a credential field tells the worker "offer to record" once.
  const stopSuggestionObserver = () => {
    if (!suggestionObserver) return;
    document.removeEventListener("keydown", suggestionObserver, true);
    suggestionObserver = null;
  };
  const startSuggestionObserver = () => {
    stopSuggestionObserver();
    suggestionObserver = (event) => {
      if (!event.isTrusted || macroExecution || !isCredentialInput(event.target)) return;
      stopSuggestionObserver();
      chrome.runtime.sendMessage({ type: "KV_RECORD_SUGGEST" }).catch(() => undefined);
    };
    document.addEventListener("keydown", suggestionObserver, true);
    return { ok: true, hasCredentialFields: hasCredentialFields() };
  };
  // ---- End recording mode ----

  chrome.runtime.onMessage.addListener((request, _sender, sendResponse) => {
    if (!["KV_FILL_SELECTED", "KV_AUTO_TYPE_SELECTED", "KV_AUTO_TYPE_MACRO_PREPARE", "KV_AUTO_TYPE_MACRO_STEP", "KV_AUTO_TYPE_MACRO_ABORT",
      "KV_RECORD_START", "KV_RECORD_STOP", "KV_RECORD_OBSERVE", "KV_EXTRA_FIELDS_DESCRIBE", "KV_EXTRA_FIELDS_FILL",
      "KV_STRUCTURED_FILL", "KV_OBSERVE_PAYMENT", "KV_FILL_PAYMENT"].includes(request?.type)) return false;
    if (window.top !== window) {
      sendResponse({ ok: false, error: "CROSS_ORIGIN_FRAME" });
      return false;
    }
    if (request.type === "KV_RECORD_START") { sendResponse(startRecorder(request.recordId)); return false; }
    if (request.type === "KV_STRUCTURED_FILL") {
      const structured = globalThis.__keyVaultStructuredFill;
      sendResponse(structured?.fill ? structured.fill(request) : { ok: false, error: "FORM_NOT_FOUND" });
      return false;
    }
    if (request.type === "KV_OBSERVE_PAYMENT" || request.type === "KV_FILL_PAYMENT") {
      const structured = globalThis.__keyVaultStructuredFill;
      const result = request.type === "KV_OBSERVE_PAYMENT"
        ? structured?.observePayment(request.expected, request.requestId, request.hosted === true)
        : structured?.fillPayment(request);
      sendResponse(result ?? { ok: false, error: "PAYMENT_NOT_FOUND" });
      return false;
    }
    if (request.type === "KV_RECORD_STOP") { stopRecorder(); sendResponse({ ok: true }); return false; }
    if (request.type === "KV_RECORD_OBSERVE") { sendResponse(startSuggestionObserver()); return false; }
    if (request.type === "KV_EXTRA_FIELDS_DESCRIBE") { sendResponse(document.visibilityState === "visible" ? describeExtraInputs() : { ok: false, error: "INACTIVE_DOCUMENT" }); return false; }
    if (request.type === "KV_EXTRA_FIELDS_FILL") { sendResponse(fillExtraInputs(request)); return false; }
    if (request.type === "KV_AUTO_TYPE_MACRO_ABORT") {
      if (macroExecution?.executionId === request.executionId) macroExecution = null;
      sendResponse({ ok: true });
      return false;
    }
    if (request.type === "KV_AUTO_TYPE_MACRO_PREPARE") {
      sendResponse(prepareMacro(request.executionId, request.firstPurpose));
      return false;
    }
    if (request.type === "KV_AUTO_TYPE_MACRO_STEP") {
      sendResponse(runMacroStep(request));
      return false;
    }
    if (request.type === "KV_AUTO_TYPE_SELECTED") {
      if (document.visibilityState !== "visible") { sendResponse(macroFallback("INACTIVE_DOCUMENT")); return false; }
      const detection = detectStandardLoginForm();
      if (!detection.ok) {
        sendResponse(macroFallback(detection.error));
        return false;
      }
      if (detection.usernameField && typeof request.username === "string") setNativeValue(detection.usernameField, request.username);
      setNativeValue(detection.passwordField, String(request.password ?? ""));
      detection.passwordField.focus();
      sendResponse({ ok: true, strategy: "standard-form", usernameFilled: Boolean(detection.usernameField), submitted: false });
      return false;
    }
    // A use_only value is never shown to the person, so it gets the same "exactly one form" rule as an AI request,
    // and both keep to fields that are on screen right now.
    const strict = request.source === "ai-approved" || request.source === "use-only";
    const find = strict ? (root, selector) => [...root.querySelectorAll(selector)].filter(isUsable) : queryUsable;
    const passwordFields = find(document, 'input[type="password"]').filter(unclaimed);
    if (passwordFields.length === 0) {
      if (!strict && typeof request.username === "string" && request.username !== "") {
        const rows = usernameRows(document, find);
        const lone = rows[pickLoneUsername(rows)]?.field;
        if (lone) {
          setNativeValue(lone, request.username);
          lone.focus();
          sendResponse({ ok: true, usernameFilled: true, passwordFilled: false });
          return false;
        }
      }
      sendResponse({ ok: false, error: "PASSWORD_FIELD_NOT_FOUND" });
      return false;
    }

    if (strict && passwordFields.length !== 1) {
      sendResponse({ ok: false, error: "AMBIGUOUS_FORM" });
      return false;
    }

    const passwordField = passwordFields.find((field) => field === document.activeElement) ?? passwordFields[0];
    const form = passwordField.form ?? passwordField.closest("form");
    const usernameMatches = usernameRows(form ?? document, find, passwordField);
    const usernameField = usernameMatches[pickUsername(usernameMatches, Boolean(form))]?.field ?? null;

    if (strict && usernameMatches.length > 1) {
      sendResponse({ ok: false, error: "AMBIGUOUS_FORM" });
      return false;
    }

    if (usernameField && typeof request.username === "string") setNativeValue(usernameField, request.username);
    setNativeValue(passwordField, String(request.password ?? ""));
    passwordField.focus();
    sendResponse({ ok: true, usernameFilled: Boolean(usernameField) });
    return false;
  });
}
