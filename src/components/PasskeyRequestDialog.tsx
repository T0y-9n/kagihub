import { useState } from 'react'
import { itemFieldValue } from '../features/vault/itemKinds'
import type { VaultEntry } from '../features/vault/types'
import type { NativePasskeyRequest } from '../features/passkeys/nativePasskey'
import { t } from '../i18n/index.ts'

export function PasskeyRequestDialog({ request, candidates, onCreate, onUse, onFallback }: {
  request: NativePasskeyRequest
  candidates: readonly VaultEntry[]
  onCreate: () => Promise<void>
  onUse: (entry: VaultEntry) => Promise<void>
  onFallback: () => Promise<void>
}) {
  const [selectedId, setSelectedId] = useState(candidates[0]?.id ?? '')
  const [busy, setBusy] = useState(false)
  const run = async (action: () => Promise<void>) => {
    if (busy) return
    setBusy(true)
    try { await action() } finally { setBusy(false) }
  }
  const selected = candidates.find(entry => entry.id === selectedId)
  return <div className="modal-backdrop">
    <section className="modal app-delivery-dialog" role="dialog" aria-modal="true" aria-label={t('パスキーの確認')}>
      <div className="modal-header"><div><span className="eyebrow">{t('パスキー')}</span>
        <h2>{request.type === 'passkey.create' ? t('このサイトにパスキーを作りますか') : t('このサイトで使うパスキーを選んでください')}</h2></div></div>
      <p className="dialog-lead">{t('サイト: ')}<strong>{request.rp_id}</strong></p>
      {'origin' in request && <p>{t('要求元: ')}<strong>{request.origin}</strong></p>}
      {request.type === 'passkey.create' ? <>
        <p>{t('利用者名: ')}<strong>{request.username}</strong></p>
        <p className="safety-callout">{t('秘密鍵は金庫に保存し、ブラウザ拡張には渡しません。')}</p>
        <div className="dialog-actions"><button type="button" onClick={() => void run(onFallback)} disabled={busy}>{t('使わない')}</button>
          <button type="button" className="primary" onClick={() => void run(onCreate)} disabled={busy}>{busy ? t('保存中…') : t('作って保存する')}</button></div>
      </> : <>
        <fieldset><legend>{t('使うパスキー')}</legend>{candidates.map(entry => <label key={entry.id}>
          <input type="radio" name="passkey" value={entry.id} checked={selectedId === entry.id} onChange={() => setSelectedId(entry.id)} />
          <span>{itemFieldValue(entry, 'passkey-username') || entry.title}</span>
        </label>)}</fieldset>
        <div className="dialog-actions"><button type="button" onClick={() => void run(onFallback)} disabled={busy}>{t('使わない')}</button>
          <button type="button" className="primary" onClick={() => selected && void run(() => onUse(selected))} disabled={busy || !selected}>{busy ? t('署名中…') : t('このパスキーを使う')}</button></div>
      </>}
    </section>
  </div>
}
