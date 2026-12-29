/** Length of the text once written as a JSON string. Fifteen waiting requests stay within the pending-list limit. */
export const APP_SIGNATURE_MESSAGE_MAX_BYTES = 4096

// Characters a person cannot see, or that change how the rest is shown. Joined emoji fall under this too.
const HIDDEN = /(?![\t\n])[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800\u{13441}\u{13442}\u{16FE4}\u{1D159}]|(?![ \u3000])\p{Zs}/u
// Right-to-left letters reorder the numbers around them on the screen, so the order read is not the order signed.
const RIGHT_TO_LEFT = /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufeff\u{10800}-\u{10fff}\u{1e800}-\u{1efff}]/u
// Accents piled on one letter can cover the lines around it.
const PILED_MARKS = /\p{M}{4}/u

/**
 * The person approves what the window shows, so the text must be exactly what they can read.
 * The broker checks it when the app asks, and the vault checks it again before it shows or signs it.
 */
export function isReadableSignatureMessage(value: unknown): value is string {
  return typeof value === 'string' && value !== '' && value.length <= APP_SIGNATURE_MESSAGE_MAX_BYTES &&
    value === value.trim() && !HIDDEN.test(value) && !RIGHT_TO_LEFT.test(value) && !PILED_MARKS.test(value) &&
    new TextEncoder().encode(JSON.stringify(value)).length <= APP_SIGNATURE_MESSAGE_MAX_BYTES
}
