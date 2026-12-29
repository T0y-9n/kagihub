import { encodeKeyFileRecovery, encodeQr, qrToSvg } from '../../core'
import { getFormatLocale, t } from '../../i18n/translate.ts'

/**
 * Printable recovery sheet for a `.kvkey`: QR symbol plus the typed code.
 * The sheet is a second copy of the key file itself; it must be stored apart
 * from the passphrase, exactly like the file.
 */

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/gu, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]!)
}

export interface RecoverySheet {
  html: string
  qrText: string
  groups: string[]
  keyId: string
}

export async function buildRecoverySheet(keyFile: unknown, options: { label?: string; now?: Date } = {}): Promise<RecoverySheet> {
  const code = await encodeKeyFileRecovery(keyFile)
  const { keyId, createdAt } = keyFile as { keyId: string; createdAt: string }
  const svg = qrToSvg(encodeQr(code.qrText, { errorCorrection: 'Q' }), { moduleSize: 6, quietZone: 4, title: t('鍵ハブ回復QR') })
  const printedAt = (options.now ?? new Date()).toLocaleString(getFormatLocale())
  const rows = code.groups.map((group, index) => `<span class="g">${index % 4 === 0 && index > 0 ? '<br>' : ''}${escapeHtml(group)}</span>`).join('')
  const html = t('<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>鍵ハブ key ファイル回復シート</title>\n<style>\n  @page { size: A4; margin: 18mm; }\n  body { font-family: "Segoe UI", "Hiragino Sans", "Noto Sans JP", sans-serif; color: #111; margin: 0; }\n  header { display: flex; align-items: baseline; justify-content: space-between; border-bottom: 2px solid #173f32; padding-bottom: 6px; }\n  h1 { font-size: 20px; margin: 0; color: #173f32; }\n  .warn { margin: 14px 0; padding: 10px 12px; border: 1.5px solid #b23b3b; border-radius: 8px; background: #fff5f5; font-size: 13px; }\n  .sheet { display: flex; gap: 24px; align-items: flex-start; margin-top: 16px; }\n  .sheet svg { width: 62mm; height: 62mm; }\n  .code { font-family: "Cascadia Mono", Consolas, "Courier New", monospace; font-size: 17px; letter-spacing: 1px; line-height: 1.9; }\n  .g { display: inline-block; width: 5.6ch; }\n  dl { font-size: 12px; display: grid; grid-template-columns: max-content 1fr; gap: 4px 14px; margin: 14px 0 0; }\n  dt { color: #555; } dd { margin: 0; }\n  ol { font-size: 12px; padding-left: 18px; line-height: 1.6; }\n  .sign { margin-top: 26px; font-size: 12px; display: flex; gap: 32px; }\n  .sign span { flex: 1; border-bottom: 1px solid #333; padding-bottom: 2px; }\n</style></head><body>\n<header><h1>鍵ハブ key ファイル回復シート</h1><span>{value}</span></header>\n<div class="warn"><strong>このシートは key ファイル (.kvkey) そのものの写しです。</strong> 金庫パスフレーズと同じ場所に置かないでください。紛失・撮影流出時は、新しい key ファイルへ速やかに切り替えてください。</div>\n<div class="sheet">{svg}<div><div class="code">{rows}</div><dl><dt>Key ID</dt><dd>{value2}</dd><dt>作成</dt><dd>{value3}</dd><dt>印刷</dt><dd>{value4}</dd></dl></div></div>\n<ol>\n<li>ロック画面の「回復シートのQRを読み取る」でカメラか画像から読み取ると、key ファイルとして使えます。</li>\n<li>QRが読めない場合は、23組の文字を順に入力します。0 と O、1 と I / L は同じ文字として扱われます。</li>\n<li>読み取ったあとは「key ファイルを保存」で .kvkey を作り直せます。</li>\n</ol>\n<div class="sign"><span>保管場所: </span><span>確認者: </span><span>日付: </span></div>\n<script>window.addEventListener(\'load\',()=>setTimeout(()=>window.print(),150))</script>\n</body></html>', { value: escapeHtml(options.label ?? ''), svg, rows, value2: escapeHtml(keyId), value3: escapeHtml(new Date(createdAt).toLocaleString(getFormatLocale())), value4: escapeHtml(printedAt) })
  return { html, qrText: code.qrText, groups: code.groups, keyId }
}

/** Opens the sheet in a new window for printing. Returns false when the popup was blocked. */
export function openRecoverySheet(sheet: RecoverySheet): boolean {
  const popup = window.open('', '_blank', 'width=900,height=1100')
  if (!popup) return false
  popup.document.open()
  popup.document.write(sheet.html)
  popup.document.close()
  return true
}
