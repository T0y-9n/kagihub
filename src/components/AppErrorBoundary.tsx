import { Component, type ReactNode } from 'react'
import { t } from '../i18n'

/** Without this, one exception while drawing leaves a blank window and no way back. Reopening locks the vault. */
export class AppErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false }
  static getDerivedStateFromError() { return { failed: true } }
  render(): ReactNode {
    if (!this.state.failed) return this.props.children
    return <main className="boot-screen" role="alert">
      <h1>{t('画面を表示できませんでした')}</h1>
      <p>{t('保存済みの金庫はそのまま残っています。開き直すと、ロック画面から始まります。')}</p>
      <button type="button" className="primary" onClick={() => window.location.reload()}>{t('開き直す')}</button>
    </main>
  }
}
