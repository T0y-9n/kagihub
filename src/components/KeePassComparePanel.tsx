import { AlertTriangle, CheckCircle2, ShieldCheck } from 'lucide-react'
import type { CompareLack, CompareResult, CompareRow } from '../features/import/keepass-compare'
import { t, tKey } from '../i18n/index.ts'

const LACK_LABEL: Record<CompareLack, string> = { url: tKey('サイト'), notes: tKey('メモ'), otp: tKey('ワンタイムコード'), custom: tKey('追加の欄'), attachments: tKey('添付') }
const lackText = (row: CompareRow) => row.lacks.map((lack) => t(LACK_LABEL[lack])).join(t('・'))

function resultText(row: CompareRow): string {
  if (row.status === 'missing') return t('鍵ハブに無い')
  if (row.status === 'incomplete') return t('足りない: {value}', { value: lackText(row) })
  const later = row.changedLater ? t('（後に変えたのは {value}）', { value: row.changedLater === 'keepass' ? 'KeePass' : t('鍵ハブ') }) : ''
  return t('パスワードが違う{later}{value}', { later, value: row.lacks.length > 0 ? t(' / 足りない: {value}', { value: lackText(row) }) : '' })
}

const ORDER = { missing: 0, different: 1, incomplete: 2, saved: 3, empty: 4 } as const

/** Read-only result: names only, no login ID and no value, so the screen can be shown to someone helping. */
export function KeePassComparePanel({ result, onImportMissing, onReset, onClose }: {
  result: CompareResult
  onImportMissing: () => void
  onReset: () => void
  onClose: () => void
}) {
  const { counts } = result
  const open = result.rows.filter((row) => row.status !== 'saved' && row.status !== 'empty').sort((a, b) => ORDER[a.status] - ORDER[b.status])
  return <>
    <div className="import-toolbar"><span><strong>{t('見比べた結果')}</strong>{t(': KeePass {total}件 / そろっている {saved}件 / 鍵ハブに無い {missing}件 / パスワードが違う {different}件 / 足りない中身がある {incomplete}件{value}{value2}', { total: counts.total, saved: counts.saved, missing: counts.missing, different: counts.different, incomplete: counts.incomplete, value: counts.empty > 0 ? t(' / 中身が空 {empty}件', { empty: counts.empty }) : '', value2: counts.recycleBin > 0 ? t(' / KeePass のごみ箱 {recycleBin}件（見比べていません）', { recycleBin: counts.recycleBin }) : '' })}</span></div>
    <div className="safety-callout" role="status"><ShieldCheck size={20} /><p><strong>{t('金庫には何も書いていません。')}</strong>{t('個人と共有の両方を、名前・サイト・ログインID・パスワードで見比べました。ログインIDとパスワードはこの画面に出しません。KeePass の履歴・アイコン・自動入力の設定は見比べていません。')}</p></div>
    {open.length === 0
      ? <p className="file-caption"><CheckCircle2 size={14} />{t(' 見比べた物は、すべて鍵ハブに在ります。')}</p>
      : <div className="import-table-wrap"><table className="compare-table" aria-label={t('鍵ハブとそろっていない項目')}><thead><tr><th>{t('KeePass の項目')}</th><th className="compare-result">{t('結果')}</th></tr></thead><tbody>{open.map((row) => <tr key={row.uuid}><td><strong>{row.title}</strong><small>{row.fullPath}</small></td><td className="compare-result"><span className="duplicate"><AlertTriangle size={14} />{resultText(row)}</span></td></tr>)}</tbody></table></div>}
    <div className="modal-actions"><button type="button" className="secondary" onClick={onReset}>{t('選び直す')}</button>
      {counts.missing > 0 && <button type="button" className="secondary" onClick={onImportMissing}>{t('無い {missing}件の取り込みへ進む', { missing: counts.missing })}</button>}
      <button type="button" className="primary" onClick={onClose}>{t('閉じる')}</button></div>
  </>
}
