import { useMemo, useState } from 'react'
import { suggestedEntryFolderIds } from '../features/vault/categories'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { confirmedCaptureDecision, type CaptureDecision, type CaptureDecisionSelection, type CaptureOption, type CaptureReview } from './passwordCaptureReview'
import { t, tKey } from '../i18n/index.ts'

interface Props {
  review: CaptureReview
  entries: VaultEntry[]
  busy: boolean
  onConfirm: (decision: CaptureDecision) => void
  onClose: () => void
  onDiscard?: () => void
}

const spaceLabel = { shared: tKey('共有'), personal: tKey('個人') }

const optionKey = (item: CaptureOption) => item.space + '/' + item.id

export function PasswordCaptureDialog({ review, entries, busy, onConfirm, onClose, onDiscard }: Props) {
  const [entryId, setEntryId] = useState(review.options.length === 1 ? optionKey(review.options[0]!) : '')
  const [space, setSpace] = useState<SpaceKind | ''>('')
  const [folder, setFolder] = useState('')
  const [verifiedResult, setVerifiedResult] = useState(false)
  const [title, setTitle] = useState(new URL(review.origin).hostname)
  const suggestedFolders = useMemo(() => space
    ? suggestedEntryFolderIds(entries, space, title, review.origin, [])
    : new Set<string>(), [entries, space, title, review.origin])
  const option = review.options.find(item => optionKey(item) === entryId)
  const selection: CaptureDecisionSelection | null = review.allowCreate
    ? space && title.trim() && folder ? { kind: 'create', space, title, parentId: folder === '/' ? null : folder } : null
    : option ? { kind: option.kind, entryId: option.id, space: option.space } : null
  const confirmedDecision = confirmedCaptureDecision(selection, verifiedResult)
  const label = review.allowCreate ? t('この場所に保存') : option?.kind === 'mark-used' ? t('利用日時だけ更新') : t('パスワードを更新')
  return <div className="modal-backdrop"><section className="modal" role="dialog" aria-modal="true" aria-labelledby="capture-review-heading">
    <div className="modal-header"><h2 id="capture-review-heading">{t('ログイン情報の保存を確認')}</h2></div>
    <p><strong>{review.origin}</strong></p>
    <p>{t('サイトへの送信を検出しました。認証の成否は未確認です。')}</p>
    <p>{t('送信したID（確認用） ')}<bdi>{review.accountHint}</bdi></p>
    {review.allowCreate ? <>
      <p>{review.siteKnown ? t('このサイトの別のアカウントとして登録します。') : t('このサイトのログイン情報を新しく登録します。')}</p>
      <label>{t('項目名')}<input value={title} onChange={event => setTitle(event.target.value)} maxLength={200} /></label>
      <label>{t('保存先のスペース')}<select value={space} onChange={event => { setSpace(event.target.value as SpaceKind); setFolder('') }}>
        <option value="">{t('選択してください')}</option>{review.spaces.map(item => <option key={item} value={item}>{t(spaceLabel[item])}</option>)}
      </select></label>
      <label>{t('保存先のフォルダー')}<select value={folder} disabled={!space} onChange={event => setFolder(event.target.value)}>
        <option value="">{t('選択してください')}</option><option value="/">{t('一番上')}</option>
        {suggestedFolders.size > 0 && <optgroup label={t('保存先の候補')}>
          {review.folders.filter(item => item.space === space && suggestedFolders.has(item.id)).map(item => <option key={item.id} value={item.id}>{item.title}</option>)}
        </optgroup>}
        <optgroup label={suggestedFolders.size > 0 ? t('その他のフォルダー') : t('フォルダー')}>
          {review.folders.filter(item => item.space === space && !suggestedFolders.has(item.id)).map(item => <option key={item.id} value={item.id}>{item.title}</option>)}
        </optgroup>
      </select></label>
    </> : review.options.length ? <>
      <label>{t('登録済みの項目')}<select value={entryId} onChange={event => setEntryId(event.target.value)}>
        <option value="">{t('選択してください')}</option>{review.options.map(item => <option key={optionKey(item)} value={optionKey(item)}>
          {t('{value} ／ {title} — {path}{value2}', { value: t(spaceLabel[item.space]), title: item.title, path: item.path, value2: item.disambiguator ? t('（識別 {disambiguator}）', { disambiguator: item.disambiguator }) : '' })}
        </option>)}
      </select></label>
      {option && <p>{option.kind === 'mark-used' ? t('登録済みの値と一致します。選んだ項目の利用日時を更新できます。') : t('登録済みの値と異なります。選んだ項目のパスワードを変更します。')}</p>}
    </> : <p>{t('今回の入力と保存先を照合した結果、更新できる項目はありません。')}</p>}
    {(review.allowCreate || review.options.length > 0) && <label><input type="checkbox" checked={verifiedResult}
      onChange={event => setVerifiedResult(event.target.checked)} />{t('サイトでログイン、登録、または変更が受け付けられたことを自分で確認しました')}</label>}
    <div className="modal-actions"><button type="button" className="secondary" disabled={busy} onClick={onClose}>{t('保存せず閉じる')}</button>
      {onDiscard && <button type="button" className="secondary" disabled={busy} onClick={onDiscard}>{t('候補を破棄')}</button>}
      <button type="button" className="primary" disabled={!confirmedDecision || busy} onClick={() => confirmedDecision && onConfirm(confirmedDecision)}>{busy ? t('保存中…') : label}</button></div>
  </section></div>
}
