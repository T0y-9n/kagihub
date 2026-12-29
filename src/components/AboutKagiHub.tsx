import { version } from '../../package.json'
import { t } from '../i18n'
import { SiteLink } from './SiteLink'

// i18n-data: the credit NOTICE.md asks for, word for word
const CREDIT = 'Based on KagiHub (鍵ハブ) by T0y-9n'

/**
 * Appropriate Legal Notices (GPL section 0) for the person using the app. NOTICE.md asks a derived work that shows
 * such notices to keep the credit line there. The line and the copyright are fixed text and are not translated.
 */
export function AboutKagiHub() {
  return <div className="about-kagihub">
    <p><strong>{t('鍵ハブ')}</strong> {t('バージョン {version}', { version })}</p>
    <p>Copyright (C) 2026 T0y-9n</p>
    <p>{t('GNU GPL 第 3 版か、それより新しい版の条件で、使う・直す・配ることができます。保証はありません。')}</p>
    <p>{t('直した物や、一部を元にした物を配る時は、ソースも渡し、次の表示を残してください。')}</p>
    <p><q lang="en">{CREDIT}</q></p>
    <p><SiteLink className="url-link" url="https://www.gnu.org/licenses/gpl-3.0.html">{t('ライセンスの全文を開く')}</SiteLink></p>
  </div>
}
