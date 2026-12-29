import { Eye, EyeOff } from 'lucide-react'
import { useState } from 'react'
import {
  BANK_ACCOUNT_TYPE_OPTIONS, cardBrand, DEFAULT_EXPIRY_NOTICE_DAYS, ENV_TARGET_LABELS, ENV_TARGET_WINDOWS_USER, EXPIRY_NOTICE_CHOICES,
  ITEM_KIND_SPECS, luhnValid, normalizeCardExpiry, WIFI_SECURITY_OPTIONS, type ItemFieldSpec, type ItemKind,
} from '../features/vault/itemKinds'
import { envNameProblem } from '../features/vault/osEnvironment'
import type { ItemFieldPurpose } from '../features/vault/types'
import { t } from '../i18n'

type Values = Partial<Record<ItemFieldPurpose, string>>

interface Props {
  kind: ItemKind
  values: Values
  onChange: (purpose: ItemFieldPurpose, value: string) => void
}

/** A hidden input with the same eye button as the password: shown only while the person asks. */
function SecretInput({ spec, value, onChange }: { spec: ItemFieldSpec; value: string; onChange: (value: string) => void }) {
  const [visible, setVisible] = useState(false)
  return <div className="password-input-row">
    <input type={visible ? 'text' : 'password'} value={value} onChange={(event) => onChange(event.target.value)}
      inputMode={spec.input === 'text' ? undefined : 'numeric'} autoComplete="off" spellCheck={false} />
    {spec.revealable !== false && <button type="button" className="generator-open" onClick={() => setVisible(!visible)}
      aria-label={visible ? t('{label}を隠す', { label: t(spec.label) }) : t('{label}を表示', { label: t(spec.label) })}>{visible ? <EyeOff size={17} /> : <Eye size={17} />}</button>
    }
  </div>
}

/** The card number's brand, and a warning when the check digit does not match (one digit mistyped). */
function CardNumberHint({ value }: { value: string }) {
  const digits = value.replace(/[\s-]/g, '')
  if (digits.length < 4) return null
  const brand = cardBrand(digits)
  const valid = luhnValid(digits)
  return <small className={`card-number-hint ${valid ? '' : 'warning'}`} role={!valid && digits.length >= 12 ? 'alert' : undefined}>
    {brand ?? t('ブランド不明')}{!valid && digits.length >= 12 && t('・番号の最後の桁が合いません。打ち間違いがないか確かめてください。')}
  </small>
}

/** The fields of a non-login item, in the order the kind lists them. */
export function ItemFieldsEditor({ kind, values, onChange }: Props) {
  const spec = ITEM_KIND_SPECS[kind]
  return <>
    {spec.fields.map((field) => {
      const value = values[field.purpose] ?? ''
      const set = (next: string) => onChange(field.purpose, next)
      if (field.input === 'multiline') return <label className="span-2" key={field.purpose}>{t(field.label)}
        <textarea className="multiline-field item-note-input" rows={8} value={value} onChange={(event) => set(event.target.value)} /></label>
      if (field.input === 'checkbox') return <label className="checkbox span-2" key={field.purpose}>
        <input type="checkbox" checked={value === 'true'} onChange={(event) => set(event.target.checked ? 'true' : 'false')} />{t(field.label)}</label>
      if (field.sensitive) return <label key={field.purpose}>{t(field.label)}<SecretInput spec={field} value={value} onChange={set} />
        {field.input === 'card-number' && <CardNumberHint value={value} />}</label>
      if (field.input === 'env-target') return <label key={field.purpose}>{t(field.label)}
        <select value={value || ENV_TARGET_WINDOWS_USER} onChange={(event) => set(event.target.value)}>
          {Object.entries(ENV_TARGET_LABELS).map(([target, label]) => <option key={target} value={target}>{t(label)}</option>)}
        </select>
        <small>{t('書く先は HKCU\\Environment です。システム全体（管理者の権限が要る）には登録しません。')}</small></label>
      if (field.input === 'wifi-security') return <label key={field.purpose}>{t(field.label)}
        <select value={value || field.defaultValue} onChange={(event) => set(event.target.value)}>
          {WIFI_SECURITY_OPTIONS.map((option) => <option key={option} value={option}>{t(option)}</option>)}
        </select></label>
      if (field.input === 'bank-account-type') return <label key={field.purpose}>{t(field.label)}
        <select value={value || field.defaultValue} onChange={(event) => set(event.target.value)}>
          {BANK_ACCOUNT_TYPE_OPTIONS.map((option) => <option key={option} value={option}>{t(option)}</option>)}
        </select></label>
      if (field.input === 'env-name') {
        const problem = value.trim() ? envNameProblem(value.trim()) : null
        return <label key={field.purpose}>{t(field.label)}
          <input value={value} placeholder={field.placeholder && t(field.placeholder)} onChange={(event) => set(event.target.value)} autoComplete="off" spellCheck={false}
            aria-invalid={problem ? 'true' : undefined} />
          {problem && <small className="form-error" role="alert">{problem}</small>}</label>
      }
      if (field.input === 'date') return <label key={field.purpose}>{t(field.label)}
        <input type="date" value={value} onChange={(event) => set(event.target.value)} /></label>
      const badExpiry = field.input === 'card-expiry' && value.trim() !== '' && normalizeCardExpiry(value) === null
      return <label key={field.purpose} className={field.purpose === 'id-type' ? 'span-2' : undefined}>{t(field.label)}
        <input value={value} placeholder={field.placeholder && t(field.placeholder)} onChange={(event) => set(event.target.value)} autoComplete="off"
          inputMode={field.input === 'card-expiry' || field.input === 'digits' ? 'numeric' : undefined} aria-invalid={badExpiry ? 'true' : undefined} />
        {badExpiry && <small className="form-error" role="alert">{t('月/年（例 03/27）で入れてください。')}</small>}
      </label>
    })}
    {spec.expiry && <label>{t('期限の知らせ')}
      <select aria-label={t('期限の知らせ')} value={values['expiry-notice-days'] || String(DEFAULT_EXPIRY_NOTICE_DAYS)}
        onChange={(event) => onChange('expiry-notice-days', event.target.value)}>
        {EXPIRY_NOTICE_CHOICES.map((days) => <option key={days} value={days}>{noticeLabel(days)}</option>)}
      </select>
      <small>{t('更新の講習や手続きに合わせて、早めに知らせることもできます。')}</small>
    </label>}
  </>
}

export function noticeLabel(days: number): string {
  const text = days % 365 === 0 ? t('期限の{years}年前', { years: days / 365 }) : t('期限の{days}日前', { days })
  return days === DEFAULT_EXPIRY_NOTICE_DAYS ? t('{text}（既定）', { text }) : text
}
