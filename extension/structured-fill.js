// General form detection starts at the top document. Hosted payments have a separate approval path.
if (!globalThis.__keyVaultStructuredFill) {
  const CARD_ROLES = new Set(["cc-name", "cc-number", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc"]);
  const IDENTITY_ROLES = new Set(["name", "given-name", "family-name", "postal-code", "address-level1", "address-level2", "address-line1", "address-line2", "tel", "email", "organization"]);

  const text = (value) => String(value ?? "").normalize("NFKC").replace(/\s+/gu, " ").trim();
  // Split camelCase before lowering the case, so "billingState" reads as two words.
  const wordsOf = (value) => {
    return String(value ?? "").normalize("NFKC").replace(/([a-z0-9])([A-Z])/gu, "$1 $2").replace(/\s+/gu, " ").trim().toLowerCase();
  };
  const signal = (field) => wordsOf([
    ...(field.labels ? [...field.labels].map((label) => label.textContent) : []),
    field.getAttribute("aria-label"), field.getAttribute("placeholder"), field.getAttribute("title"), field.name, field.id,
  ].filter(Boolean).join(" "));
  const usable = (element) => {
    const view = element.ownerDocument.defaultView;
    if (!view || element.disabled || element.readOnly) return false;
    const rect = element.getBoundingClientRect();
    const style = view.getComputedStyle(element);
    return rect.width > 0 && rect.height > 0 && style.display !== "none" && style.visibility !== "hidden" && Number(style.opacity) > 0;
  };
  const autocompleteRole = (field, roles) => {
    const tokens = (field.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/u);
    return tokens.find((token) => roles.has(token)) ?? null;
  };
  const cardRoleOf = (value) => {
    if (/セキュリティ.?コード|カード.?確認.?(?:コード|番号)|cvc|cvv|csc|security.?code/u.test(value)) return "cc-csc";
    if (/有効期限.*(?:月|month)|exp(?:iry)?.?month/u.test(value)) return "cc-exp-month";
    if (/有効期限.*(?:年|year)|exp(?:iry)?.?year/u.test(value)) return "cc-exp-year";
    if (/有効期限|(?<!\p{Script=Han})期限|expir(?:y|ation|es)|(?<![a-z])(?:cc|card)?.?exp(?:.?date)?(?![a-z])/u.test(value)) return "cc-exp";
    if (/カード.?番号|card.?number|cc.?number|\bpan\b/u.test(value)) return "cc-number";
    if (/カード.?名義|(?<!\p{Script=Han})名義|card.?holder|name.?on.?card/u.test(value)) return "cc-name";
    return null;
  };
  const cardFallbackRole = (field) => cardRoleOf(signal(field));
  const identityRoleOf = (value) => {
    if (/郵便番号|postal|zip.?code/u.test(value)) return "postal-code";
    if (/都道府県|prefecture|(?<![a-z])state(?![a-z])|province/u.test(value)) return "address-level1";
    if (/市区町村|市町村|(?<![a-z])(?:city|town)(?![a-z])|address.?level.?2/u.test(value)) return "address-level2";
    if (/建物|マンション|address.?line.?2|building|apartment|suite/u.test(value)) return "address-line2";
    if (/番地|町名|住所|address.?line.?1|street/u.test(value)) return "address-line1";
    if (/電話|携帯|(?<![a-z])tel(?:.?no)?(?![a-z])|phone/u.test(value)) return "tel";
    if (/メール|e.?mail/u.test(value)) return "email";
    if (/会社|勤務先|組織|organization|company/u.test(value)) return "organization";
    if (/氏名|お名前|full.?name|^name$/u.test(value)) return "name";
    if (/姓|苗字|名字|family.?name|last.?name|surname/u.test(value)) return "family-name";
    if (/^名$|given.?name|first.?name/u.test(value)) return "given-name";
    return null;
  };
  const identityFallbackRole = (field) => identityRoleOf(signal(field));

  const pageDocuments = () => {
    const documents = [document];
    let crossOriginFrame = false;
    for (let index = 0; index < documents.length; index += 1) {
      const owner = documents[index];
      for (const frame of owner.querySelectorAll("iframe")) {
        if (!usable(frame)) continue;
        let source;
        try { source = new URL(frame.getAttribute("src") || owner.URL, owner.URL); }
        catch { crossOriginFrame = true; continue; }
        if (source.origin !== location.origin) { crossOriginFrame = true; continue; }
        try {
          if (frame.contentDocument) documents.push(frame.contentDocument);
          else crossOriginFrame = true;
        } catch { crossOriginFrame = true; }
      }
    }
    return { documents, crossOriginFrame };
  };
  const candidates = (kind) => {
    const { documents, crossOriginFrame } = pageDocuments();
    const roles = kind === "card" ? CARD_ROLES : IDENTITY_ROLES;
    const rows = [];
    for (const owner of documents) {
      for (const field of owner.querySelectorAll("input, select, textarea")) {
        if (!usable(field)) continue;
        const declared = autocompleteRole(field, roles);
        const role = declared ?? (kind === "card" ? cardFallbackRole(field) : identityFallbackRole(field));
        if (role) rows.push({ field, role, declared: declared !== null });
      }
    }
    return { rows, crossOriginFrame };
  };

  const findField = (fields, purpose, labels = []) => {
    const exact = fields.find((field) => field?.purpose === purpose && typeof field.value === "string" && field.value !== "");
    if (exact) return exact.value;
    for (const pattern of labels) {
      const found = fields.find((field) => typeof field?.label === "string" && pattern.test(text(field.label).toLowerCase()) && typeof field.value === "string" && field.value !== "");
      if (found) return found.value;
    }
    return "";
  };
  const cardValues = (fields) => {
    const expiry = findField(fields, "card-expiry");
    const match = expiry.match(/^\s*(\d{1,2})\s*[-/]\s*(\d{2}|\d{4})\s*$/u);
    const month = match ? match[1].padStart(2, "0") : "";
    const year = match ? (match[2].length === 2 ? `20${match[2]}` : match[2]) : "";
    return {
      "cc-name": findField(fields, "card-holder"),
      "cc-number": findField(fields, "card-number").replace(/[^0-9]/gu, ""),
      "cc-exp": month && year ? `${month}/${year.slice(-2)}` : expiry,
      "cc-exp-month": month,
      "cc-exp-year": year,
      "cc-csc": findField(fields, "card-cvc"),
    };
  };
  const identityValues = (fields) => ({
    name: findField(fields, "id-name", [/^氏名$/u, /^お名前$/u, /^name$/u]),
    "given-name": findField(fields, "given-name", [/^名$/u, /given.?name|first.?name/u]),
    "family-name": findField(fields, "family-name", [/^姓$/u, /苗字|名字|family.?name|last.?name|surname/u]),
    "postal-code": findField(fields, "postal-code", [/郵便番号|postal|zip/u]),
    "address-level1": findField(fields, "address-level1", [/都道府県|prefecture|state|province/u]),
    "address-level2": findField(fields, "address-level2", [/市区町村|市町村|city|town/u]),
    "address-line1": findField(fields, "address-line1", [/^住所$|番地|町名|address.?1|street/u]),
    "address-line2": findField(fields, "address-line2", [/建物|マンション|address.?2|building|apartment|suite/u]),
    tel: findField(fields, "tel", [/電話|携帯|tel|phone/u]),
    email: findField(fields, "email", [/メール|e.?mail/u]),
    organization: findField(fields, "organization", [/会社|勤務先|組織|organization|company/u]),
  });

  const selectValue = (field, value, role) => {
    const wanted = text(value).toLowerCase();
    const numeric = wanted.replace(/^0/u, "");
    const option = [...field.options].find((item) => {
      const optionValue = text(item.value).toLowerCase();
      const optionText = text(item.textContent).toLowerCase();
      return optionValue === wanted || optionText === wanted || optionValue.replace(/^0/u, "") === numeric || optionText.replace(/[^0-9]/gu, "") === numeric ||
        (role === "address-level1" && optionText.includes(wanted));
    });
    return option?.value ?? null;
  };
  const valueForTarget = (field, role, raw) => {
    if (role === "cc-exp" && field.getAttribute("type")?.toLowerCase() === "month") {
      const match = raw.match(/^(\d{2})\/(\d{2})$/u);
      return match ? `20${match[2]}-${match[1]}` : raw;
    }
    if (role === "cc-exp-year" && (field.maxLength === 2 || /yy(?!yy)/iu.test(field.placeholder ?? ""))) return raw.slice(-2);
    return raw;
  };
  const prepareValue = (field, value, role) => {
    const view = field.ownerDocument.defaultView;
    if (!view) return null;
    let next = valueForTarget(field, role, value);
    if (field instanceof view.HTMLSelectElement) {
      next = selectValue(field, next, role);
      if (next === null) return null;
    }
    const prototype = field instanceof view.HTMLSelectElement ? view.HTMLSelectElement.prototype
      : field instanceof view.HTMLTextAreaElement ? view.HTMLTextAreaElement.prototype : view.HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(prototype, "value")?.set;
    return typeof setter === "function" ? () => setter.call(field, next) : null;
  };

  const setValue = (field, value, role) => {
    const write = prepareValue(field, value, role);
    if (!write) return false;
    write();
    const view = field.ownerDocument.defaultView;
    field.dispatchEvent(new view.Event("input", { bubbles: true, composed: true }));
    field.dispatchEvent(new view.Event("change", { bubbles: true, composed: true }));
    return true;
  };

  const paymentObservations = new Map();
  const visible = (element) => usable(element) && !element.closest('[inert], [hidden], [aria-hidden="true"]') &&
    (element.checkVisibility?.({ opacityProperty: true, visibilityProperty: true }) ?? true);
  // Scrolling can bring the box into view; a box parked at a negative page position can never be shown.
  const withinPage = (rect, scrollX, scrollY) => {
    return rect.right + scrollX > 0 && rect.bottom + scrollY > 0;
  };
  // A person who presses fill sees only the page, so nothing goes into a field they could not find by scrolling.
  const shownToPerson = (element) => {
    const view = element.ownerDocument.defaultView;
    if (!visible(element) || !withinPage(element.getBoundingClientRect(), view.scrollX, view.scrollY)) return false;
    return view === window || !view.frameElement || shownToPerson(view.frameElement);
  };
  // Fields that declare their role come first. Once a form declares any, a guess counts only inside such a form.
  const fillOrder = (rows) => {
    const declared = rows.filter((row) => row.declared);
    const guessed = rows.filter((row) => !row.declared && (!declared.length || declared.some((other) => other.field.form === row.field.form)));
    return [...declared, ...guessed];
  };
  const visibleUnique = (root, selector) => {
    const elements = [...root.querySelectorAll(selector)].filter(visible);
    return elements.length === 1 ? elements[0] : null;
  };
  const safeFormTarget = (action) => {
    try {
      const url = new URL(action, location.href);
      return url.origin === location.origin && !url.username && !url.password;
    } catch { return false; }
  };
  const rowIdentity = (field, role) => JSON.stringify([
    role, field.name, field.type, field.maxLength, field.placeholder,
    field instanceof HTMLSelectElement ? Array.from(field.options, option => [option.value, option.text, option.disabled]) : null,
  ]);
  const paymentAmount = /^(?:0|[1-9][0-9]{0,9})(?:\.[0-9]{1,3})?$/u;
  const selectedTotal = () => {
    const selection = window.getSelection();
    if (!selection || selection.rangeCount !== 1 || selection.isCollapsed) return null;
    const node = selection.getRangeAt(0).commonAncestorContainer;
    const element = node instanceof HTMLElement ? node : node.parentElement;
    return element && text(selection.toString()) === text(element.innerText) ? element : null;
  };

  const paymentDisplay = (manualElement) => {
    if (manualElement !== undefined) {
      if (!manualElement?.isConnected || !visible(manualElement)) return null;
      const value = text(manualElement.innerText);
      if (value.length > 18) return null;
      const parts = value.split(/\s+/u);
      if (parts.length !== 2) return null;
      const [amount, currency] = /^[A-Z]{3}$/u.test(parts[0]) ? parts.toReversed() : parts;
      if (!paymentAmount.test(amount) || !/^[A-Z]{3}$/u.test(currency)) return null;
      return { merchant: "", amount, currency, display: [manualElement] };
    }
    const seller = visibleUnique(document, '[itemprop~="seller"]');
    const total = visibleUnique(document, '[itemprop~="totalPaymentDue"]');
    if (!seller || !total) return null;
    const price = visibleUnique(total, '[itemprop~="price"]');
    const currencyNode = visibleUnique(total, '[itemprop~="priceCurrency"]');
    const merchant = text(seller.innerText);
    const amount = text(price?.innerText);
    const currency = text(currencyNode?.innerText);
    if (!merchant || merchant.length > 120 || /\p{C}/u.test(merchant) ||
      !paymentAmount.test(amount) || !/^[A-Z]{3}$/u.test(currency)) return null;
    return { merchant, amount, currency, display: [seller, total, price, currencyNode] };
  };

  const paymentSnapshot = (manualElement, hosted = false) => {
    if (window.top !== window || document.visibilityState !== "visible" || location.protocol !== "https:") return null;

    const rows = [];
    for (const field of document.querySelectorAll("input, select")) {
      if (!visible(field)) continue;
      const role = autocompleteRole(field, CARD_ROLES) ?? cardFallbackRole(field);
      if (role) rows.push({ field, role, identity: rowIdentity(field, role) });
    }
    const number = rows.find(row => row.role === "cc-number");
    if (hosted) {
      if (number) return null;
      const amountDisplay = paymentDisplay(manualElement);
      if (!amountDisplay) return manualElement === undefined ? null : { manualSelectionNeeded: true };
      const { display, ...payment } = amountDisplay;
      return { payment: { host: location.hostname, ...payment }, rows: [], url: location.href, display };
    }
    const form = number?.field.form;
    if (!form || form.method !== "post" || !safeFormTarget(form.action) || !form.contains(number.field)) return null;
    const roles = new Set();
    for (const { field, role } of rows) {
      if (field.form !== form || !form.contains(field) || roles.has(role)) return null;
      if (field instanceof HTMLInputElement && !["text", "tel", "number", "month", "password"].includes(field.type)) return null;
      roles.add(role);
    }
    if (roles.has("cc-exp") && (roles.has("cc-exp-month") || roles.has("cc-exp-year"))) return null;
    for (const submitter of form.elements) {
      if (submitter.hasAttribute("formaction") && !safeFormTarget(submitter.formAction)) return null;
      if (submitter.hasAttribute("formmethod") && submitter.formMethod !== "post") return null;
    }
    const amountDisplay = paymentDisplay(manualElement);
    if (!amountDisplay) return manualElement === undefined ? null : { manualSelectionNeeded: true };
    const { display, ...payment } = amountDisplay;
    return { payment: { host: location.hostname, ...payment }, rows, form, action: form.action, url: location.href, display };
  };

  const amountKey = (amount) => amount.includes(".") ? amount.replace(/0+$/u, "").replace(/\.$/u, "") : amount;
  const observePayment = (expected = {}, requestId = "", hosted = false) => {
    const manual = !document.querySelector('[itemprop~="seller"], [itemprop~="totalPaymentDue"]');
    const current = paymentSnapshot(manual ? selectedTotal() : undefined, hosted);
    if (!current) return { ok: false, error: "PAYMENT_NOT_FOUND", ...(pageDocuments().crossOriginFrame ? { crossOriginFrame: true } : {}) };
    if (current.manualSelectionNeeded) return { ok: false, manualSelectionNeeded: true };
    const { payment } = current;
    if ((expected.host !== undefined && expected.host !== payment.host) ||
      (expected.merchant !== undefined && text(expected.merchant) !== payment.merchant) ||
      (expected.amount !== undefined && (typeof expected.amount !== "string" || amountKey(expected.amount) !== amountKey(payment.amount))) ||
      (expected.currency !== undefined && expected.currency !== payment.currency)) return { ok: false, error: "PAYMENT_MISMATCH" };
    for (const [id, observation] of paymentObservations) {
      if (observation.requestId === requestId || observation.expiresAt <= Date.now()) paymentObservations.delete(id);
    }
    if (paymentObservations.size >= 3) return { ok: false, error: "PAYMENT_NOT_FOUND" };
    const paymentId = crypto.randomUUID();
    paymentObservations.set(paymentId, { ...current, manual, hosted, requestId, expiresAt: Date.now() + 30_000 });
    return { ok: true, paymentId, payment, manualTotal: manual };
  };

  const fillPayment = ({ paymentId, fields, includeSecurityCode, manualTotal }) => {
    const previous = paymentObservations.get(paymentId);
    paymentObservations.delete(paymentId);
    if (!previous || previous.expiresAt <= Date.now()) return { ok: false, error: "PAYMENT_EXPIRED" };
    if (previous.manual && (
      typeof manualTotal?.amount !== "string" || !paymentAmount.test(manualTotal.amount) ||
      amountKey(manualTotal.amount) !== amountKey(previous.payment.amount) ||
      manualTotal.currency !== previous.payment.currency
    )) return { ok: false, error: "PAYMENT_MISMATCH" };
    const current = paymentSnapshot(previous.manual ? previous.display[0] : undefined, previous.hosted);
    if (!current?.payment || current.form !== previous.form || current.action !== previous.action || current.url !== previous.url ||
      JSON.stringify(current.payment) !== JSON.stringify(previous.payment) ||
      current.display.some((node, index) => node !== previous.display[index]) ||
      current.rows.length !== previous.rows.length ||
      current.rows.some((row, index) => row.field !== previous.rows[index].field || row.identity !== previous.rows[index].identity)) {
      return { ok: false, error: "PAYMENT_CHANGED" };
    }
    if (previous.hosted) return { ok: true };
    if (!Array.isArray(fields)) return { ok: false, error: "INVALID_REQUEST" };
    const values = cardValues(fields);
    if (!values["cc-number"]) return { ok: false, error: "FORM_NOT_FOUND" };
    const writes = [];
    for (const { field, role } of current.rows) {
      if (!values[role] || (role === "cc-csc" && includeSecurityCode !== true)) continue;
      const write = prepareValue(field, values[role], role);
      if (!write) return { ok: false, error: "FORM_NOT_FOUND" };
      writes.push(write);
    }
    // Use the native setters without dispatching page events that could submit the form.
    for (const write of writes) write();
    return { ok: true };
  };

  const stripeObservations = new Map();
  const stripeRows = (topOrigin) => {
    const ancestors = location.ancestorOrigins ? Array.from(location.ancestorOrigins) : [];
    if (window.top === window || window.origin !== "https://js.stripe.com" ||
      !ancestors.length || !ancestors.every(origin => origin === topOrigin) ||
      document.visibilityState !== "visible") return [];
    const rows = [];
    for (const field of document.querySelectorAll("input")) {
      const role = autocompleteRole(field, CARD_ROLES);
      if (!role || !["text", "tel", "number", "password"].includes(field.type) ||
        field.disabled || field.readOnly || field.closest('[inert], [hidden], [aria-hidden="true"]')) continue;
      // The combined Stripe Element may reserve layout for expiry and CVC before revealing them.
      const { width, height } = field.getBoundingClientRect();
      if (width <= 0 || height <= 0 || field.checkVisibility?.() === false) continue;
      rows.push({ field, role, identity: rowIdentity(field, role) });
    }
    return rows;
  };

  const observeStripeFrame = (paymentId, topOrigin, requestId) => {
    const rows = stripeRows(topOrigin);
    const now = Date.now();
    for (const [id, observation] of stripeObservations) {
      if (observation.expiresAt <= now || observation.requestId === requestId) stripeObservations.delete(id);
    }
    if (!rows.length || stripeObservations.size >= 3) return [];
    stripeObservations.set(paymentId, { rows, requestId, expiresAt: now + 30_000 });
    return rows.map(row => row.role);
  };

  const stripePaymentRows = (paymentId, topOrigin, consume) => {
    const previous = stripeObservations.get(paymentId);
    if (consume) stripeObservations.delete(paymentId);
    if (!previous || previous.expiresAt <= Date.now()) return null;
    const rows = stripeRows(topOrigin);
    return rows.length === previous.rows.length &&
      rows.every((row, i) => row.field === previous.rows[i].field && row.identity === previous.rows[i].identity)
      ? rows : null;
  };

  const fillStripeFrame = async (paymentId, topOrigin, fields, includeSecurityCode) => {
    const expiresAt = stripeObservations.get(paymentId)?.expiresAt;
    const rows = stripePaymentRows(paymentId, topOrigin, true);
    if (!rows) return false;
    const values = cardValues(fields);
    const writes = [];
    for (const { field, role } of rows) {
      if (!values[role] || (role === "cc-csc" && !includeSecurityCode)) continue;
      const write = prepareValue(field, values[role], role);
      if (!write) return false;
      writes.push({ field, role, write });
    }
    // Let Stripe update the combined Element after the number before notifying it about other fields.
    const number = writes.find(({ role }) => role === "cc-number");
    if (number) {
      number.write();
      number.field.dispatchEvent(new Event("input", { bubbles: true }));
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      if (Date.now() >= expiresAt) return false;
      const current = stripeRows(topOrigin);
      if (current.length !== rows.length ||
        current.some((row, index) => row.field !== rows[index].field || row.identity !== rows[index].identity)) return false;
    }
    for (const { field, role, write } of writes) {
      if (role === "cc-number") continue;
      write();
      field.dispatchEvent(new Event("input", { bubbles: true }));
    }
    return true;
  };

  const fill = (request) => {
    if (!request || !["card", "identity"].includes(request.kind) || !Array.isArray(request.fields)) return { ok: false, error: "INVALID_REQUEST" };
    const values = request.kind === "card" ? cardValues(request.fields) : identityValues(request.fields);
    const { rows, crossOriginFrame } = candidates(request.kind);
    const usedRoles = new Set();
    let filled = 0;
    let securityCodeFilled = false;
    for (const { field, role } of fillOrder(rows.filter((row) => shownToPerson(row.field)))) {
      if (usedRoles.has(role) || !values[role]) continue;
      if (role === "cc-csc" && request.includeSecurityCode !== true) continue;
      if (setValue(field, values[role], role)) {
        usedRoles.add(role);
        filled += 1;
        if (role === "cc-csc") securityCodeFilled = true;
      }
    }
    const securityCodeAvailable = request.kind === "card" && Boolean(values["cc-csc"]);
    for (const key of Object.keys(values)) values[key] = "";
    if (filled === 0) return { ok: false, error: crossOriginFrame ? "CROSS_ORIGIN_FRAME" : "FORM_NOT_FOUND" };
    return { ok: true, filled, securityCodeAvailable, securityCodeFilled };
  };

  globalThis.__keyVaultStructuredFill = Object.freeze({
    fill, observePayment, fillPayment, observeStripeFrame, fillStripeFrame,
    checkStripeFrame: (paymentId, topOrigin) => Boolean(stripePaymentRows(paymentId, topOrigin, false)),
  });
}
