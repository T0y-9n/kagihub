// ---- Mailbox password rotation ----
// Pure helpers: no chrome APIs, no network, no globals except crypto. The impure wiring (broker calls,
// storage, delivery) lives in background/handoff.js so this file stays unit-testable with real crypto.
//
// Vocabulary
//   staged record  the new password Key Vault generated for one rotation handoff. Held in memory,
//                  with a sealed copy on disk (background/rotation-store.js), until the PWA persists it
//                  into the encrypted entry as a *pending* value next to the still-valid old one.
//   outcome        Mail-Thunder's promote / rollback report, read back from the broker. Carries no secret,
//                  so it may be kept durably (chrome.storage.local) once the PWA holds the pending value.

/**
 * XServer mailbox password policy.
 * Source: https://www.xserver.ne.jp/manual/man_mail_bulkadd.php (new server panel)
 *   8 to 32 half-width characters: letters, digits and these symbols: ! # $ % = ~ ^ | : _ [ ] { } . + - * /
 * The panel also refuses guessable values such as digits only, so every class below is guaranteed to appear
 * at least once. 24 characters sits well inside 8..32 and is far longer than the contract's 8 character floor.
 */
export const MAILBOX_PASSWORD_POLICY = Object.freeze({
  length: 24,
  minLength: 8,
  maxLength: 32,
  classes: Object.freeze([
    "abcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "0123456789",
    "!#$%=~^|:_[]{}.+-*/",
  ]),
});

const defaultRandom = (length) => crypto.getRandomValues(new Uint8Array(length));

/** Rejection sampling: a modulo of a raw byte would bias the low indices of a set that does not divide 256. */
function secureIndex(size, random) {
  const ceiling = 256 - (256 % size);
  for (;;) {
    const value = random(1)[0];
    if (value !== undefined && value < ceiling) return value % size;
  }
}

/**
 * One character from every class, the rest from their union, then a Fisher-Yates shuffle so the guaranteed
 * characters do not sit in class order.
 */
export function generateFromClasses(classes, length, random = defaultRandom) {
  if (!Array.isArray(classes) || classes.length === 0 || classes.some((value) => typeof value !== "string" || value.length === 0)) throw new Error("INVALID_CHARACTER_CLASSES");
  if (!Number.isSafeInteger(length) || length < classes.length) throw new Error("INVALID_LENGTH");
  const combined = classes.join("");
  const output = classes.map((characters) => characters[secureIndex(characters.length, random)]);
  while (output.length < length) output.push(combined[secureIndex(combined.length, random)]);
  for (let index = output.length - 1; index > 0; index -= 1) {
    const target = secureIndex(index + 1, random);
    const temporary = output[index];
    output[index] = output[target];
    output[target] = temporary;
  }
  return output.join("");
}

/** The value Key Vault generates for a mailbox rotation. Never logged, never shown, never sent to the AI. */
export function generateMailboxPassword(random = defaultRandom) {
  return generateFromClasses(MAILBOX_PASSWORD_POLICY.classes, MAILBOX_PASSWORD_POLICY.length, random);
}

export const ROTATION_PURPOSE = "mail_password_rotation";
export const ROTATION_STAGED_KEY = "rotationStaged";
export const ROTATION_OUTCOMES_KEY = "rotationOutcomes";
/** Matches the broker's ROTATION_REPORT_WINDOW_MS: after this a staged value is presented to the human instead. */
export const ROTATION_REPORT_WINDOW_MS = 24 * 60 * 60 * 1000;
export const MAX_ROTATION_RECORDS = 20;

const TOKEN_43 = /^[A-Za-z0-9_-]{43}$/;
const ROTATION_STATES = new Set(["ROTATION_PENDING", "ROTATION_PROMOTED", "ROTATION_ROLLED_BACK", "ROTATION_UNRESOLVED"]);

/** One entry of the broker's GET /v1/apps/rotations. Secret-free by construction; anything else is dropped. */
export function validateBrokerRotation(value) {
  if (!value || typeof value !== "object") return null;
  const { handoffId, appId, displayName, state, deliveredAt, resolvedAt, verified } = value;
  if (
    typeof handoffId !== "string" || !TOKEN_43.test(handoffId) ||
    typeof appId !== "string" || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(appId) ||
    typeof displayName !== "string" || displayName.length < 1 || displayName.length > 80 ||
    typeof state !== "string" || !ROTATION_STATES.has(state) ||
    typeof deliveredAt !== "number" || !Number.isFinite(deliveredAt) ||
    (resolvedAt !== null && typeof resolvedAt !== "number") ||
    (verified !== null && typeof verified !== "boolean")
  ) return null;
  return { handoffId, appId, displayName, state, deliveredAt, resolvedAt, verified };
}

/** Creates the record held while Mail-Thunder verifies the new value. `newPassword` reaches disk only sealed. */
// `targetSpace` names the vault (personal or shared) of the chosen item: the two can hold the same item id.
export function stageRotationRecord({ handoffId, credentialId, credentialPath, targetSpace = null, newPassword, stagedAt }) {
  return { handoffId, credentialId, credentialPath, targetSpace, newPassword, stagedAt, outcome: null };
}

export function validateStagedRecord(value) {
  if (!value || typeof value !== "object") return null;
  const { handoffId, credentialId, credentialPath, newPassword, stagedAt, outcome } = value;
  const targetSpace = value.targetSpace ?? null;
  if (
    (targetSpace !== null && targetSpace !== "personal" && targetSpace !== "shared") ||
    typeof handoffId !== "string" || !TOKEN_43.test(handoffId) ||
    typeof credentialId !== "string" || credentialId.length < 1 || credentialId.length > 100 ||
    typeof credentialPath !== "string" || credentialPath.length > 1000 ||
    (newPassword !== null && (typeof newPassword !== "string" || newPassword.length < MAILBOX_PASSWORD_POLICY.minLength || newPassword.length > 10000)) ||
    typeof stagedAt !== "number" || !Number.isFinite(stagedAt) ||
    (outcome !== null && outcome !== "promote" && outcome !== "rollback")
  ) return null;
  return { handoffId, credentialId, credentialPath, targetSpace, newPassword, stagedAt, outcome };
}

/**
 * Folds the broker's rotation list into the records this worker holds.
 * - promote  -> the pending value becomes the entry's password and the old one is dropped
 * - rollback -> the pending value is dropped and the old one stays
 * - unresolved (24 h with no report) -> kept and shown to the human at the next rotate request
 * Records with no matching broker rotation are left alone (the broker restarted, or the report is still due).
 */
export function foldRotationOutcomes(records, brokerRotations, now = Date.now()) {
  const byId = new Map(brokerRotations.map((rotation) => [rotation.handoffId, rotation]));
  const resolved = [];
  const unresolved = [];
  const next = [];
  for (const record of records) {
    const rotation = byId.get(record.handoffId);
    const outcome = rotation?.state === "ROTATION_PROMOTED" ? "promote" : rotation?.state === "ROTATION_ROLLED_BACK" ? "rollback" : record.outcome;
    const updated = outcome === record.outcome ? record : { ...record, outcome };
    if (updated.outcome) resolved.push(updated);
    else if (rotation?.state === "ROTATION_UNRESOLVED" || updated.stagedAt <= now - ROTATION_REPORT_WINDOW_MS) unresolved.push(updated);
    next.push(updated);
  }
  return { records: next, resolved, unresolved };
}

/**
 * What the human is shown before approving another rotation for the same entry while an earlier one is still
 * unresolved. Length and age only - never the value.
 */
export function unresolvedNotice(records, credentialId = null, now = Date.now()) {
  return records
    .filter((record) => (credentialId === null || record.credentialId === credentialId) && !record.outcome && record.stagedAt <= now - ROTATION_REPORT_WINDOW_MS)
    .map((record) => ({ handoffId: record.handoffId, credentialPath: record.credentialPath, stagedAt: record.stagedAt, hoursWaiting: Math.floor((now - record.stagedAt) / (60 * 60 * 1000)) }));
}

/** Secret-free projection kept on disk once the PWA holds the pending value in the encrypted vault. */
export function toDurableRecord(record) {
  return { handoffId: record.handoffId, credentialId: record.credentialId, credentialPath: record.credentialPath, targetSpace: record.targetSpace ?? null, newPassword: null, stagedAt: record.stagedAt, outcome: record.outcome };
}
