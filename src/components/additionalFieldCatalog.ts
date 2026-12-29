import type { CredentialField } from '../features/vault/types'

export interface AdditionalFieldPreset {
  label: string
  purpose: CredentialField['purpose']
  sensitive: boolean
  autofill: boolean
  multiline?: boolean
}

export interface AdditionalFieldGroup {
  label: string
  fields: AdditionalFieldPreset[]
  placement?: boolean
}

export function createCredentialField(preset: AdditionalFieldPreset, id: string): CredentialField {
  return {
    id, label: preset.label, purpose: preset.purpose, value: '',
    sensitive: preset.sensitive, autofill: preset.autofill,
  }
}

const textField = (label: string, purpose: CredentialField['purpose'] = 'text', multiline = false): AdditionalFieldPreset => ({
  label, purpose, sensitive: false, autofill: purpose === 'email', multiline,
})
const secretField = (label: string, multiline = false): AdditionalFieldPreset => ({
  label, purpose: 'secret', sensitive: true, autofill: false, multiline,
})

// i18n-data: the labels are stored in the vault as they are. Screens show them through t().
export const ADDITIONAL_FIELD_GROUPS: AdditionalFieldGroup[] = [
  { label: 'ログイン・メール', fields: [
    textField('メールアドレス', 'email'), textField('アカウントID', 'account-id'), textField('組織／テナント', 'tenant'),
    textField('Webメール追加URL'), textField('IMAPサーバー'), textField('IMAPポート'), textField('IMAP暗号方式'),
    textField('SMTPサーバー'), textField('SMTPポート'), textField('SMTP暗号方式'), textField('SMTPユーザー名'), secretField('SMTPパスワード'),
  ] },
  { label: 'API・トークン', fields: [
    secretField('APIキー'), secretField('APIシークレット'), secretField('アクセストークン'), secretField('シークレットトークン'),
    secretField('リフレッシュトークン'), secretField('個人用アクセストークン'), secretField('Bearerトークン'),
    textField('クライアントID'), secretField('クライアントシークレット'), secretField('Webhookの署名シークレット'), secretField('署名の鍵'),
  ] },
  { label: 'クラウド', fields: [textField('アクセスキーID'), secretField('シークレットアクセスキー'), secretField('サービスアカウントの鍵（JSON）', true)] },
  { label: '鍵・証明書', fields: [
    secretField('SSHの秘密鍵', true), secretField('秘密鍵（PEM）', true), secretField('鍵のパスフレーズ'),
    textField('証明書（PEM）', 'text', true), secretField('暗号化の鍵'),
  ] },
  // Sent to the browser extension: matched to a page input by heading, or one digit at a time for
// "3桁目と8桁目" (digits 3 and 8).
  { label: '銀行', fields: [{ ...secretField('暗証番号'), autofill: true }, { ...secretField('確認番号'), autofill: true }] },
  { label: '回復・認証', fields: [secretField('回復コード', true), secretField('PIN・暗証番号'), secretField('秘密の質問の答え')] },
  { label: '接続', fields: [
    secretField('データベースのパスワード'), secretField('接続文字列'), secretField('Wi-Fiのパスワード'),
    secretField('VPNの事前共有鍵'), secretField('管理画面のパスワード'),
  ] },
  { label: 'ライセンス', fields: [secretField('ライセンスキー'), secretField('プロダクトキー')] },
  { label: '置き先', fields: [], placement: true },
  { label: '任意', fields: [textField('任意のテキスト'), secretField('任意の秘密項目', true)] },
]
