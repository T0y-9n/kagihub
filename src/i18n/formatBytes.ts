import { getFormatLocale } from './index'

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes.toLocaleString(getFormatLocale())} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toLocaleString(getFormatLocale(), { maximumFractionDigits: 1 })} KB`
  return `${(bytes / 1024 / 1024).toLocaleString(getFormatLocale(), { maximumFractionDigits: 1 })} MB`
}
