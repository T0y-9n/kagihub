import { getLocale } from '../../i18n/translate.ts'
/**
 * Reading the dates kept in the card, identity and license expiry fields. Those fields hold whatever
 * the editor or an importer wrote: the editor's MM/YYYY and YYYY-MM-DD, a raw YYYYMM month from a
 * 1Password card, Unix seconds from a 1Password date field, or free text from KeePass and CSV.
 * Everything that reads one of these dates goes through here so the list, the detail, the search
 * and the security screen agree on the same day.
 */

export interface CalendarDay {
  year: number
  month: number
  day: number
}

/** The purposes whose value is an expiry date. */
export type ExpiryFieldPurpose = 'card-expiry' | 'id-expiry' | 'license-expiry' | 'certificate-expiry'

/** MM/YY, MM/YYYY, YYYY-MM or MMYY to `MM/YYYY`; null when it is not a month. */
export function normalizeCardExpiry(value: string): string | null {
  const text = value.trim()
  const match = /^(\d{1,2})\s*\/\s*(\d{2}|\d{4})$/.exec(text) ?? /^(\d{2})(\d{2})$/.exec(text)
  const iso = /^(\d{4})-(\d{1,2})$/.exec(text)
  const month = Number(iso ? iso[2] : match?.[1])
  const yearText = iso ? iso[1] : match?.[2]
  if (!yearText || !Number.isInteger(month) || month < 1 || month > 12) return null
  const year = yearText.length === 2 ? 2000 + Number(yearText) : Number(yearText)
  return `${String(month).padStart(2, '0')}/${year}`
}

function realDay(year: number, month: number, day: number): CalendarDay | null {
  const date = new Date(Date.UTC(year, month - 1, day))
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day ? { year, month, day } : null
}

function monthEnd(year: number, month: number): CalendarDay | null {
  if (!Number.isInteger(month) || month < 1 || month > 12) return null
  return { year, month, day: new Date(Date.UTC(year, month, 0)).getUTCDate() }
}

/** A full day: YYYY-MM-DD with - / or ., YYYYMMDD, or "YYYY年M月D日". Null when it is not a real day. */
function readFullDay(text: string): CalendarDay | null {
  const match = /^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})$/.exec(text) ?? /^(\d{4})(\d{2})(\d{2})$/.exec(text)
    ?? /^(\d{4})\s*年\s*(\d{1,2})\s*月\s*(\d{1,2})\s*日$/u.exec(text)
  return match ? realDay(Number(match[1]), Number(match[2]), Number(match[3])) : null
}

/** A month without a day, as its last day: the card forms, YYYY/MM, YYYYMM or "YYYY年M月". */
function readMonth(text: string): CalendarDay | null {
  const card = normalizeCardExpiry(text)
  if (card) return monthEnd(Number(card.slice(3)), Number(card.slice(0, 2)))
  const match = /^(\d{4})[/.](\d{1,2})$/.exec(text) ?? /^(\d{4})(\d{2})$/.exec(text) ?? /^(\d{4})\s*年\s*(\d{1,2})\s*月$/u.exec(text)
  return match ? monthEnd(Number(match[1]), Number(match[2])) : null
}

/**
 * Unix seconds (9 to 11 digits) as the UTC calendar day: 1Password writes a date field as midnight
 * UTC of the chosen day, and the importer keeps that number as the field value.
 */
function readTimestamp(text: string): CalendarDay | null {
  if (!/^\d{9,11}$/.test(text)) return null
  const date = new Date(Number(text) * 1000)
  return { year: date.getUTCFullYear(), month: date.getUTCMonth() + 1, day: date.getUTCDate() }
}

/**
 * The last valid day an expiry field names; null when the value cannot be read as a date.
 * A card is valid to the last day of its month, even when a full day was stored.
 */
export function readExpiryDay(purpose: ExpiryFieldPurpose, value: string): CalendarDay | null {
  const text = value.trim()
  if (!text) return null
  const full = readFullDay(text)
  if (purpose === 'card-expiry') {
    if (full) return monthEnd(full.year, full.month)
    return readMonth(text)
  }
  return full ?? readMonth(text) ?? readTimestamp(text)
}

/** Calendar days from the local day of `now` to `day`; negative once it has passed. */
export function daysUntil(day: CalendarDay, now: Date): number {
  const today = Date.UTC(now.getFullYear(), now.getMonth(), now.getDate())
  return Math.round((Date.UTC(day.year, day.month - 1, day.day) - today) / 86_400_000)
}

export function formatCalendarDay(day: CalendarDay): string {
  return `${day.year}-${String(day.month).padStart(2, '0')}-${String(day.day).padStart(2, '0')}`
}

/** A stored `YYYY-MM-DD` day in the display language. Read as local parts, so no time zone can shift it. */
export function shownDay(day: string): string {
  const [year, month, date] = day.split('-').map(Number)
  const locale = getLocale()
  return new Date(year, month - 1, date).toLocaleDateString(locale, locale === 'ja'
    ? { year: 'numeric', month: '2-digit', day: '2-digit' } : { year: 'numeric', month: 'short', day: 'numeric' })
}
