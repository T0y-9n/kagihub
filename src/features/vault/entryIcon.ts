import type { EntryKind } from './types'
import { tKey } from '../../i18n/translate'
/**
 * Which icon an entry gets.
 *
 * Every login looked identical - one key, several hundred times - so the list could only be read
 * by its text. The category is derived from what the entry already holds (its title and URL), not
 * from a new field to fill in: a vault imported from KeePass has no category, and asking for one
 * per entry would be a worse answer than a good guess that is always there.
 *
 * The guess is deterministic and local. Nothing here leaves the device, and an entry that matches
 * nothing keeps the plain key, which is never wrong - only unspecific.
 */

export type EntryIconKind =
  | 'group' | 'note' | 'card' | 'identity' | 'license' | 'bank' | 'wifi' | 'server' | 'env' | 'client-certificate' | 'passkey' | 'mail' | 'money' | 'shopping' | 'government' | 'network' | 'cloud'
  | 'social' | 'code' | 'media' | 'computer' | 'design' | 'game' | 'travel' | 'health' | 'key'

/** Japanese and English cues, longest-meaning first: the first rule that matches wins. */
// i18n-data: cue words matched against item titles and URLs, not shown to the person.
const RULES: ReadonlyArray<{ kind: EntryIconKind, cues: readonly string[] }> = [
  { kind: 'mail', cues: ['メール', 'mail', 'gmail', 'outlook', 'imap', 'smtp', 'thunderbird', 'webmail'] },
  { kind: 'bank', cues: ['銀行', 'バンキング', 'bank', '信用金庫', '信金', 'ゆうちょ', '証券', 'securities'] },
  { kind: 'money', cues: ['電子マネー', 'カード', 'card', 'pay', '決済', 'wallet', 'suica', 'paypay', 'paypal', 'credit', '請求', 'invoice', '会計', 'freee', 'マネーフォワード'] },
  { kind: 'shopping', cues: ['ショップ', 'ショッピング', 'shop', 'store', 'amazon', '楽天', 'rakuten', 'yahoo', 'メルカリ', 'ec-'] },
  { kind: 'government', cues: ['公的', '役所', '市役所', '税', 'gov', '年金', '保険', '自治体', 'ハローワーク', 'e-tax', 'マイナ'] },
  { kind: 'network', cues: ['ネットワーク', 'network', 'router', 'ルーター', 'nas', 'vpn', 'server', 'サーバ', 'xserver', 'host', 'hosting', 'localhost', 'ssh', 'dns', 'wifi', 'wi-fi'] },
  { kind: 'cloud', cues: ['インターネット', 'internet', 'cloud', 'クラウド', 'drive', 'dropbox', 'onedrive', 'aws', 'azure', 'gcp', 'awsapps'] },
  { kind: 'social', cues: ['discord', 'slack', 'chat', 'sns', 'twitter', ' x ', 'facebook', 'instagram', 'line', 'teams', 'zoom', '掲示板'] },
  { kind: 'code', cues: ['github', 'gitlab', 'gitea', 'git', 'api', 'developer', '開発', 'npm', 'docker', 'claude', 'openai', 'anthropic'] },
  { kind: 'media', cues: ['youtube', 'music', '音楽', '動画', 'spotify', 'netflix', 'radio', 'podcast', 'prime video', 'abema'] },
  { kind: 'computer', cues: ['windows', 'microsoft', 'pc', 'パソコン', 'mac', 'macbook', 'macos', 'apple', 'bios', 'ライセンス', 'license'] },
  { kind: 'design', cues: ['adobe', 'illustrator', 'photoshop', 'figma', 'canva', 'デザイン', 'atok', 'font', 'フォント'] },
  { kind: 'game', cues: ['game', 'ゲーム', 'steam', 'nintendo', 'playstation', 'switch'] },
  { kind: 'travel', cues: ['旅行', 'travel', 'jr', 'jreast', '航空', 'ana', 'jal', 'ホテル', 'hotel', '予約'] },
  { kind: 'health', cues: ['病院', 'clinic', '医療', '健康', 'health', '薬', '歯科'] },
]

/** Short cues that are also part of unrelated words ("line" in Pipeline), so no letter may touch them. */
const WHOLE_WORDS = new Set(['pay', 'gov', 'nas', 'host', 'aws', 'gcp', 'sns', 'line', 'git', 'api', 'npm', 'pc', 'mac', 'bios', 'atok', 'jr', 'ana', 'jal'])
const matchesCue = (haystack: string, cue: string): boolean =>
  WHOLE_WORDS.has(cue) ? new RegExp(`(?<![a-z])${cue}(?![a-z])`, 'u').test(haystack) : haystack.includes(cue)

/**
 * @param title the entry title
 * @param url its first URL, if any
 * @param kind `group` short-circuits to the folder icon
 */
export function entryIconKind(title: string, url: string | null | undefined, kind: EntryKind): EntryIconKind {
  // Folders and non-login item kinds have one icon each, whatever their title says.
  if (kind === 'ssh-key') return 'key'
  if (kind !== 'login') return kind
  const haystack = ` ${title} ${hostOf(url)} `.toLowerCase()
  for (const rule of RULES) {
    if (rule.cues.some((cue) => matchesCue(haystack, cue))) return rule.kind
  }
  return 'key'
}

/** The host alone: a path or query would match cues that have nothing to do with the service. */
function hostOf(url: string | null | undefined): string {
  if (!url) return ''
  try {
    return new URL(url).host
  } catch {
    return url.replace(/^[a-z]+:\/\//i, '').split(/[/?#]/)[0] ?? ''
  }
}

/** Names shown to the person, so an icon is never a silent code. Used as its accessible label. */
export const ENTRY_ICON_LABELS: Record<EntryIconKind, string> = {
  group: tKey('グループ'), note: tKey('秘密のメモ'), card: tKey('クレジットカード'), identity: tKey('身分証・資格'), license: tKey('ソフトのライセンス'), bank: tKey('銀行口座'), wifi: 'Wi-Fi', server: tKey('サーバー・データベース'), env: tKey('環境変数'), 'client-certificate': tKey('電子証明書'), passkey: tKey('パスキー'), mail: tKey('メール'), money: tKey('決済・カード'), shopping: tKey('買い物'),
  government: tKey('公的機関'), network: tKey('ネットワーク・サーバー'), cloud: tKey('クラウド'), social: tKey('連絡・SNS'),
  code: tKey('開発'), media: tKey('動画・音楽'), computer: tKey('パソコン'), design: tKey('デザイン・入力'), game: tKey('ゲーム'),
  travel: tKey('交通・旅行'), health: tKey('医療'), key: tKey('ログイン'),
}
