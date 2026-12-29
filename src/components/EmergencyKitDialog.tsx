import { LifeBuoy, Printer, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { kitDeviceName, type EmergencyKitFacts } from '../features/security/emergencyKit'
import { t } from '../i18n/index.ts'

/**
 * One A4 portrait sheet built only from `EmergencyKitFacts`.
 * The passphrase is never filled in: the sheet has an empty box the person writes in by hand.
 */
export function EmergencyKitSheet({ facts }: { facts: EmergencyKitFacts }) {
  return <article className="emergency-kit-sheet" aria-label={t('緊急キット')}>
    <header className="emergency-kit-head"><h1>{t('鍵ハブ緊急キット')}</h1><span>{t('作成日 {createdOn}', { createdOn: facts.createdOn })}</span></header>
    <p className="emergency-kit-warn"><strong>{t('金庫パスフレーズを書き込んだこの紙は、金庫の鍵の片方そのものです。')}</strong>
      {t('key ファイルや回復シートとは別の、鍵の掛かる場所に保管してください。')}</p>
    <dl className="emergency-kit-facts">
      <div><dt>{t('この端末')}</dt><dd>{facts.deviceName}</dd></div>
      <div><dt>{t('立場')}</dt><dd>{facts.role}</dd></div>
      <div><dt>{t('使える金庫')}</dt><dd>{facts.spaces.join(t('・'))}</dd></div>
      <div><dt>{t('同期の先')}</dt><dd>{facts.syncHost ?? t('同期は使っていません')}</dd></div>
      <div><dt>{t('key ファイル')}</dt><dd>{facts.keyFileName
        ? <>{t('使っています（{keyFileName}）', { keyFileName: facts.keyFileName })}</>
        : t('使っています（ファイル名はこの端末に記録されていません）')}</dd></div>
      <div><dt>Windows Hello</dt><dd>{facts.windowsHello ? t('使っています（この端末だけ）') : t('使っていません（この端末）')}</dd></div>
    </dl>
    <section className="emergency-kit-blank">
      <h2>{t('金庫パスフレーズ（手で書く）')}</h2>
      <div className="emergency-kit-write" role="img" aria-label={t('金庫パスフレーズを手で書く欄')} />
    </section>
    <section className="emergency-kit-steps">
      <h2>{t('開き方')}</h2>
      <p>{t('金庫を開くには、')}<strong>{t('金庫パスフレーズと key ファイルの両方')}</strong>{t('が要ります。片方だけでは開きません。')}</p>
      <h3>{t('新しい端末で開くとき')}</h3>
      <ol>
        <li>{t('同期を使っていれば、今の端末の「職員と端末 → 端末を追加」で招待を作り、新しい端末で読み込みます（スタッフは管理者に頼みます）。')}</li>
        <li>{t('同期を使っていなければ、暗号化バックアップを新しい端末で復元します。')}</li>
        <li>{t('そのあと、金庫パスフレーズと key ファイルで開きます。Windows Hello は端末ごとに入れ直します。')}</li>
      </ol>
      <h3>{t('key ファイルを無くしたとき')}</h3>
      <p>{t('回復シート（解錠画面の「回復シートを印刷」）があれば、QRか文字から key ファイルを戻せます。')}</p>
      <h3>{t('パスフレーズを忘れたとき')}</h3>
      <p>{t('スタッフなら、管理者が「スタッフ・退職時の引継ぎ」で個人の金庫の中身を開き、引き継げます。管理者本人が忘れると、鍵ハブの側で戻す手段はありません。Windows Hello を入れた端末では、Hello でなら開けます。')}</p>
    </section>
  </article>
}

/** Shows the sheet inside a dialog and prints only that sheet with the browser's print window. */
export function EmergencyKitDialog({ facts, onPrint, onClose }: {
  facts: EmergencyKitFacts
  /** Told when the person asks to print (for the activity log). */
  onPrint?: () => void
  onClose: () => void
}) {
  const [typedName, setTypedName] = useState(facts.deviceName)
  const [mounted, setMounted] = useState(false)
  const shown: EmergencyKitFacts = { ...facts, deviceName: kitDeviceName(typedName) }
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose

  useEffect(() => {
    // The print copy is portalled to <body> after mount only; server rendering has no document.
    setMounted(true)
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') onCloseRef.current() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  return <div className="modal-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget) onClose() }}>
    <section className="modal emergency-kit-dialog" role="dialog" aria-modal="true" aria-label={t('緊急キット')}>
      <div className="modal-header"><div><h2>{t('緊急キット')}</h2></div>
        <button type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
      <div className="backup-boundary"><LifeBuoy /><div>
        <strong>{t('新しい端末で開くとき・パスフレーズを忘れたときのための 1 枚です')}</strong>
        <span>{t('金庫パスフレーズ・key ファイルの中身・項目の値は載せません。パスフレーズは印刷したあと、紙に手で書いてください。この窓はファイルを保存しません。')}</span>
      </div></div>
      <div className="form-grid emergency-kit-name"><label>{t('この端末の名前')}<input value={typedName} maxLength={100} aria-label={t('緊急キットに載せる端末の名前')}
        onChange={event => setTypedName(event.target.value)} /></label></div>
      <div className="emergency-kit-preview"><EmergencyKitSheet facts={shown} /></div>
      <div className="modal-actions"><button type="button" className="secondary" onClick={onClose}>{t('閉じる')}</button>
        <button type="button" className="primary" onClick={() => { onPrint?.(); window.print() }}><Printer size={17} />{t('印刷・PDF に保存')}</button></div>
    </section>
    {mounted && createPortal(<div className="emergency-kit-print"><EmergencyKitSheet facts={shown} /></div>, document.body)}
  </div>
}
