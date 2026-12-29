// Decides which page input gets which additional vault field (PIN, confirmation number, ...) without a macro.
// Runs in the service worker: content.js only reports the visible headings of each input, never a value,
// and receives back just the value for one input (for a digit challenge, just the one requested digit).

const POSITION = /(?<![0-9])([0-9]{1,2})\s*[】\])」』]?\s*(?:桁目|番目|文字目)/gu;

function normalize(text) {
  return String(text ?? "").normalize("NFKC").toLowerCase();
}

// "PIN・暗証番号" -> ["pin", "暗証番号"]: words of two or more characters, so "・" or "(確認)" never decide alone.
function labelWords(label) {
  return normalize(label).split(/[\s・/／、,()（）【】[\]「」]+/u).filter((word) => word.length >= 2);
}

function mentions(text, field) {
  const haystack = normalize(text);
  return labelWords(field.label).some((word) => haystack.includes(word));
}

export function digitPositions(text) {
  return [...normalize(text).matchAll(POSITION)].map((match) => Number(match[1])).filter((position) => position >= 1);
}

// The digit position one input asks for: its own heading first, then the shared sentence above a set of boxes.
function positionOf(input) {
  const own = digitPositions(`${input.own} ${input.near}`);
  if (own.length === 1) return own[0];
  const group = input.group;
  if (!group) return null;
  const shared = digitPositions(group.text);
  return shared.length === group.count && group.order >= 0 && group.order < shared.length ? shared[group.order] : null;
}

function fieldForPosition(input, position, fields) {
  const context = `${input.own} ${input.near} ${input.group?.text ?? ""}`;
  const digitFields = fields.map((field, index) => ({ field, index })).filter(({ field }) => Number.isInteger(field.digits));
  const longEnough = digitFields.filter(({ field }) => field.digits >= position);
  const named = longEnough.filter(({ field }) => mentions(context, field));
  if (named.length === 1) return named[0].index;
  if (named.length === 0 && digitFields.length === 1 && longEnough.length === 1) return longEnough[0].index;
  return null;
}

function fieldForHeading(input, fields) {
  for (const text of [input.own, input.near]) {
    const matches = fields.map((field, index) => ({ field, index })).filter(({ field }) => mentions(text, field));
    if (matches.length === 1) return matches[0].index;
    if (matches.length > 1) return null;
  }
  return null;
}

/**
 * @param {{ own: string, near: string, group: { id: number, text: string, count: number, order: number } | null }[]} inputs
 * @param {{ label: string, digits: number | null }[]} fields  digits = length of an all-digit value, else null
 * @returns {{ input: number, field: number, position: number | null }[]}
 */
export function planExtraFields(inputs, fields) {
  if (!Array.isArray(inputs) || !Array.isArray(fields) || fields.length === 0) return [];
  const plan = [];
  const byHeading = [];
  const undecidedGroups = new Set();
  const digits = [];
  inputs.forEach((input, index) => {
    const position = positionOf(input);
    if (position !== null) {
      // A box asking for one digit is never given the whole value, even when no field can be decided.
      const field = fieldForPosition(input, position, fields);
      if (field !== null) digits.push({ input: index, field, position, group: input.group?.id ?? null });
      else if (input.group) undecidedGroups.add(input.group.id);
      return;
    }
    const field = fieldForHeading(input, fields);
    if (field !== null) byHeading.push({ input: index, field, position: null });
  });
  // One challenge is answered whole: "3桁目と11桁目" (digits 3 and 11) never gets only its 3rd digit.
  for (const { group, ...item } of digits) if (group === null || !undecidedGroups.has(group)) plan.push(item);
  // "暗証番号" (PIN) and "暗証番号（確認）" (confirm PIN) both on the page: the field cannot tell them apart,
  // so neither is filled.
  for (const item of byHeading) {
    if (byHeading.filter((other) => other.field === item.field).length === 1) plan.push(item);
  }
  return plan.sort((a, b) => a.input - b.input);
}

// Inputs that ask for a digit position. They are kept out of the ID/password guess even when left empty,
// so a challenge box never receives the whole password.
export function digitBoxes(inputs) {
  return Array.isArray(inputs) ? inputs.flatMap((input, index) => positionOf(input) !== null ? [index] : []) : [];
}

export function extraFieldValue(value, position) {
  if (position === null) return value;
  const digits = String(value).normalize("NFKC");
  if (!/^[0-9]+$/u.test(digits) || !Number.isInteger(position) || position < 1 || position > digits.length) throw new Error("POSITION_OUT_OF_RANGE");
  return digits[position - 1];
}

export function digitLength(value) {
  const digits = String(value).normalize("NFKC");
  return /^[0-9]+$/u.test(digits) ? digits.length : null;
}
