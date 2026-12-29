import { useState } from 'react'
import {
  DEFAULT_EQUIVALENT_DOMAIN_GROUPS, addCustomEquivalentGroup, removeCustomEquivalentGroup, setDefaultEquivalentGroupEnabled,
  type EquivalentDomainSettings,
} from '../core/equivalentDomains'
import { t } from '../i18n'

/**
 * The equivalent domains section of the security window (Bitwarden "Equivalent domains"): the bundled
 * groups with a box each to switch one off, the person's own groups with a remove button, and a box to
 * add a group. The caller saves the result in the encrypted personal settings.
 */
export function EquivalentDomainsSetting({ value, onSave }: {
  value: EquivalentDomainSettings
  /** Resolves to false when it was not saved. */
  onSave: (next: EquivalentDomainSettings) => Promise<boolean>
}) {
  const [draft, setDraft] = useState('')
  const [error, setError] = useState('')
  const excluded = new Set(value.excludedDefaults)
  const add = () => {
    const result = addCustomEquivalentGroup(value, draft)
    if (!result.ok) {
      setError(result.reason === 'too-few' ? t('ドメインを2つ以上入れてください。')
        : result.reason === 'too-many' ? t('これ以上は足せません。')
          : t('ドメインとして読めないもの（co.jp のような共通の部分や IP アドレスを含む）があります。'))
      return
    }
    setError('')
    void onSave(result.settings).then((saved) => { if (saved) setDraft('') })
  }
  return <section className="equivalent-domains-setting" aria-labelledby="equivalent-domains-title">
    <h3 id="equivalent-domains-title">{t('同じサイトとして扱うドメイン')}</h3>
    <p>{t('組の中のどれかのドメインで保存した項目を、ほかのドメインのログインの頁でも候補に出します。一致の方式が完全一致の項目には効きません。設定は暗号化した個人の金庫に保存します。')}</p>
    <details>
      <summary>{t('既定の組（{count}組）', { count: DEFAULT_EQUIVALENT_DOMAIN_GROUPS.length })}</summary>
      <ul>
        {DEFAULT_EQUIVALENT_DOMAIN_GROUPS.map(group => {
          const domains = group.domains.join(', ')
          return <li key={group.id}><label>
            <input type="checkbox" checked={!excluded.has(group.id)} aria-label={t('{domains} を同じサイトとして扱う', { domains })}
              onChange={event => void onSave(setDefaultEquivalentGroupEnabled(value, group.id, event.target.checked))} />
            <span>{domains}</span>
          </label></li>
        })}
      </ul>
    </details>
    {value.custom.length > 0 && <ul aria-label={t('自分で足した組')}>
      {value.custom.map((group, index) => {
        const domains = group.join(', ')
        return <li key={domains}><span>{domains}</span>
          <button type="button" className="secondary" aria-label={t('{domains} の組を外す', { domains })}
            onClick={() => void onSave(removeCustomEquivalentGroup(value, index))}>{t('外す')}</button></li>
      })}
    </ul>}
    <label>{t('組を足す（カンマか空白で区切る）')}
      <input type="text" name="equivalent-domains-draft" aria-label={t('同じサイトとして扱うドメインの組')} placeholder="example.com, example.net"
        value={draft} onChange={event => { setDraft(event.target.value); setError('') }} />
    </label>
    <button type="button" className="secondary" onClick={add}>{t('組を足す')}</button>
    {error && <p className="form-error" role="alert">{error}</p>}
  </section>
}
