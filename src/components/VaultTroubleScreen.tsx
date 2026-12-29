import { confirmAction } from '../core/confirmAction'
import { t } from '../i18n'

/** Shown instead of the first-run screen when a vault is stored but cannot be opened as it is. */
export function VaultTroubleScreen({ trouble, onStartOver }: {
  /** `incomplete`: some of its records are gone. `unreadable`: the storage itself did not answer. */
  trouble: 'incomplete' | 'unreadable'
  onStartOver: () => void
}) {
  const incomplete = trouble === 'incomplete'
  const startOver = async () => {
    if (await confirmAction(t('用意し直すと、この端末に残っている金庫の記録は、新しい物に置き換わって戻せません。控えのファイル（.kvault）か、同じ金庫を開けるほかの端末がある時だけ進んでください。続けますか？'))) onStartOver()
  }
  return <main className="boot-screen vault-trouble" role="alert">
    <h1>{incomplete ? t('金庫の一部が見つかりません') : t('保存済みの金庫を読めませんでした')}</h1>
    <p>{incomplete
      ? t('残っている記録には触っていません。もう一度試しても同じ時は、控えのファイル（.kvault）かほかの端末から用意し直せます。')
      : t('この端末の記録には触っていません。もう一度試しても同じ時は、パソコンを再起動するか、新しい版の鍵ハブを入れてください。')}</p>
    <button type="button" className="primary" onClick={() => window.location.reload()}>{t('もう一度試す')}</button>
    {incomplete && <button type="button" className="secondary" onClick={() => void startOver()}>{t('金庫を用意し直す')}</button>}
  </main>
}
