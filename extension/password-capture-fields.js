// background.js also injects this file into tabs that already loaded it at page start, so the
// declarations live inside this function: a second run in the same isolated world must not throw.
(() => {
const MAX_FIELD_COUNT = 100;
const SENSITIVE_NON_PASSWORD = /(?:one.?time|otp|totp|verification|verify|2fa|mfa|security.?code|ワンタイム|使い捨て(?:の)?(?:確認|認証)?(?:コード|パスワード)|一時(?:的)?(?:な)?(?:確認|認証)?コード|(?:確認|認証)コード)/iu;
const SENSITIVE_FIELD_LABEL = /^(?:(?:one.?time|otp|totp|verification|verify|2fa|mfa|security.?code)(?:code|password)?|ワンタイム(?:コード|パスワード)?|使い捨て(?:の)?(?:確認|認証)?(?:コード|パスワード)|一時(?:的)?(?:な)?(?:確認|認証)?コード|(?:確認|認証)コード)(?:必須|任意|を?入力(?:してください)?)?$/iu;
const OLD_PASSWORD = /(?:(?:old|previous|prior)pass(?:word)?|pass(?:word)?(?:old|previous|prior)|(?:旧|古い|前の|以前の|過去の)パスワード|パスワード(?:旧|古い|前の|以前の|過去の))/iu;
const OLD_PASSWORD_LABEL = /^(?:(?:old|previous|prior)pass(?:word)?|pass(?:word)?(?:old|previous|prior)|(?:旧|古い|前の|以前の|過去の)パスワード|パスワード(?:旧|古い|前の|以前の|過去の))(?:必須|任意|を?入力(?:してください)?)?$/iu;

function autocompleteTokens(field) {
  return typeof field.autocomplete === "string" ? field.autocomplete.toLowerCase().split(/\s+/u).filter(Boolean) : [];
}

function normalizeFieldDescriptor(value) {
  return typeof value === "string" ? value.toLowerCase().replace(/[\p{P}\p{S}\s_]+/gu, "") : "";
}

function isExcluded(field) {
  const tokens = autocompleteTokens(field);
  if (tokens.includes("one-time-code")) return true;
  const identifiers = `${normalizeFieldDescriptor(field.name)} ${normalizeFieldDescriptor(field.id)}`;
  if (SENSITIVE_NON_PASSWORD.test(identifiers) || OLD_PASSWORD.test(identifiers)) return true;
  const label = normalizeFieldDescriptor(field.label);
  const placeholder = normalizeFieldDescriptor(field.placeholder);
  if ([label, placeholder].some(value => SENSITIVE_FIELD_LABEL.test(value) || OLD_PASSWORD_LABEL.test(value))) return true;
  if (tokens.includes("new-password")) return false;
  return [label, placeholder].some(value => SENSITIVE_NON_PASSWORD.test(value));
}

function isUsable(field) {
  return field && field.visible === true && field.disabled !== true && field.readOnly !== true &&
    typeof field.name === "string" && field.name.length > 0 && field.autofilled !== true && !isExcluded(field);
}

function selectPasswordSubmission(fields) {
  if (!Array.isArray(fields) || fields.length === 0 || fields.length > MAX_FIELD_COUNT) return null;
  const passwordFields = fields.filter((field) => field?.type === "password");
  const hasNewPasswordIntent = passwordFields.some((field) => autocompleteTokens(field).includes("new-password"));
  const usable = fields.filter(isUsable);
  const passwords = usable.filter((field) => field.type === "password");
  if (passwords.length === 0) return null;

  const newPasswords = passwords.filter((field) => autocompleteTokens(field).includes("new-password"));
  let selectedPassword;
  let passwordKind;
  if (hasNewPasswordIntent) {
    if (newPasswords.length === 0) return null;
    const unclassified = passwords.filter((field) => {
      const tokens = autocompleteTokens(field);
      return !tokens.includes("new-password") && !tokens.includes("current-password");
    });
    if (unclassified.length > 0) return null;
    selectedPassword = newPasswords[0];
    passwordKind = "new";
  } else {
    const currentPasswords = passwords.filter((field) => autocompleteTokens(field).includes("current-password"));
    if (passwords.length !== 1 || (currentPasswords.length > 1)) return null;
    selectedPassword = passwords[0];
    passwordKind = "current";
  }
  if (!selectedPassword) return null;

  const usernameFields = usable.filter((field) => autocompleteTokens(field).includes("username") &&
    ["text", "email", "tel"].includes(field.type));
  if (usernameFields.length > 1) return null;
  let username = usernameFields[0] ?? null;
  if (!username && usernameFields.length === 0) {
    const firstPasswordOrder = Math.min(...passwords.map((field) => Number.isFinite(field.order) ? field.order : 0));
    const likelyAccounts = usable.filter((field) => ["text", "email", "tel"].includes(field.type) &&
      (Number.isFinite(field.order) ? field.order : 0) < firstPasswordOrder);
    if (likelyAccounts.length === 1) username = likelyAccounts[0];
    else if (likelyAccounts.length > 1) return null;
  }
  const indexes = (rows) => rows.map((field) => field.order);
  const passwordRows = passwordKind === "new" ? newPasswords : [selectedPassword];
  return {
    usernameIndex: username?.order ?? null,
    passwordIndexes: indexes(passwordRows),
    passwordKind,
  };
}

function readSelectedPasswordSubmission(fields, selection, formData) {
  if (!Array.isArray(fields) || !selection || !Array.isArray(selection.passwordIndexes) ||
    selection.passwordIndexes.length === 0 || selection.passwordIndexes.length > MAX_FIELD_COUNT ||
    (selection.passwordKind !== "current" && selection.passwordKind !== "new") ||
    !(formData instanceof FormData) ||
    new Set(selection.passwordIndexes).size !== selection.passwordIndexes.length ||
    (selection.usernameIndex !== null && (!Number.isSafeInteger(selection.usernameIndex) || selection.usernameIndex < 0 || selection.usernameIndex >= fields.length))) return null;
  const indexes = [...selection.passwordIndexes, ...(selection.usernameIndex === null ? [] : [selection.usernameIndex])];
  if (indexes.some(index => !Number.isSafeInteger(index) || index < 0 || index >= fields.length)) return null;
  const selectedByName = new Map();
  for (const index of [...indexes].sort((left, right) => left - right)) {
    const name = fields[index]?.name;
    if (typeof name !== "string" || !name) return null;
    const matches = selectedByName.get(name) ?? [];
    matches.push(index);
    selectedByName.set(name, matches);
  }
  const valuesByIndex = new Map();
  for (const [name, matches] of selectedByName) {
    const values = formData.getAll(name);
    if (values.length !== matches.length || values.some(value => typeof value !== "string")) return null;
    matches.forEach((index, position) => valuesByIndex.set(index, values[position]));
  }
  const passwords = selection.passwordIndexes.map(index => valuesByIndex.get(index));
  if (passwords.some(value => typeof value !== "string" || value.length === 0 || value.length > 10_000 || value !== passwords[0])) return null;
  const username = selection.usernameIndex === null ? "" : valuesByIndex.get(selection.usernameIndex);
  if (typeof username !== "string" || username.length > 512) return null;
  return { username, password: passwords[0], passwordKind: selection.passwordKind };
}

function selectedFormDataSnapshot(formData, selectedFieldNames) {
  if (!(formData instanceof FormData) || !Array.isArray(selectedFieldNames) || selectedFieldNames.length === 0 ||
      selectedFieldNames.length > MAX_FIELD_COUNT || selectedFieldNames.some(name => typeof name !== "string" || !name)) return null;
  const names = [...new Set(selectedFieldNames)];
  const snapshot = names.map(name => [name, formData.getAll(name)]);
  if (snapshot.some(([, values]) => values.some(value => typeof value !== "string"))) return null;
  return snapshot;
}

function selectedFormDataMatches(formData, snapshot) {
  return snapshot.every(([name, expected]) => {
    const actual = formData.getAll(name);
    return actual.length === expected.length && actual.every((value, index) => typeof value === "string" && value === expected[index]);
  });
}

function nativeFormProperty(form, name) {
  const getter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(form), name)?.get;
  if (typeof getter !== "function") throw new TypeError("A standard form attribute cannot be read.");
  return getter.call(form);
}

function formSubmissionAction(form, submitter, pageUrl) {
  const hasSubmitterAction = typeof submitter?.hasAttribute === "function" && submitter.hasAttribute("formaction");
  const action = hasSubmitterAction ? submitter.formAction : nativeFormProperty(form, "action");
  return new URL(action || pageUrl, pageUrl);
}

function sameOriginPost(form, submitter, pageUrl) {
  try {
    const hasSubmitterMethod = typeof submitter?.hasAttribute === "function" && submitter.hasAttribute("formmethod");
    const method = (hasSubmitterMethod ? submitter.formMethod : nativeFormProperty(form, "method") || "get").toLowerCase();
    if (method !== "post") return false;
    const action = formSubmissionAction(form, submitter, pageUrl);
    return action.protocol === "https:" && action.origin === new URL(pageUrl).origin;
  } catch {
    return false;
  }
}

function afterNativeFormSubmission(submitEvent, selectedFieldNames, onSubmission) {
  const form = submitEvent.target;
  const onFormData = event => {
    // A site may construct FormData itself inside a submit listener, then cancel the submission.
    if (!event.isTrusted || event.target !== form || submitEvent.eventPhase !== Event.NONE || submitEvent.defaultPrevented) return;
    form.removeEventListener("formdata", onFormData);
    const snapshot = selectedFormDataSnapshot(event.formData, selectedFieldNames);
    if (!snapshot) return;
    setTimeout(() => {
      if (selectedFormDataMatches(event.formData, snapshot)) onSubmission(event.formData);
    }, 0);
  };
  form.addEventListener("formdata", onFormData);
  setTimeout(() => form.removeEventListener("formdata", onFormData), 0);
}

globalThis.__keyVaultPasswordCaptureFields ??= Object.freeze({ selectPasswordSubmission, readSelectedPasswordSubmission, afterNativeFormSubmission, formSubmissionAction, sameOriginPost });
})();
