// The words of the receiving page. Japanese is the key; a browser whose first language is not Japanese gets English.
const ENGLISH = {
  '鍵ハブの共有リンク': 'KagiHub shared link',
  '共有された項目': 'Shared item',
  '確かめています…': 'Checking…',
  '合言葉': 'Passphrase',
  '開く': 'Open',
  '詳しく': 'Details',
  '共有された内容はブラウザー内で復号します。鍵はリンクの # の後ろにだけあり、置き場には届きません。置き場はこの画面のプログラムを配信するため、運営者を信頼できる置き場のリンクだけを開いてください。':
    'The shared content is decrypted in your browser. The key is only in the part of the link after #, which never reaches the server. The server also delivers this page\'s code, so open links only from a server whose operator you trust.',
  '鍵ハブ: 受け取りを一時的に止めています。{seconds} 秒後にもう一度開いてください': 'KagiHub: Opening is paused for now. Try again in {seconds} seconds.',
  '開くと残りの回数が 1 つ減ります。期限: {date}': 'Opening this uses one of the remaining opens. Expires: {date}',
  '開いています…': 'Opening…',
  '置き場に届きません': 'Can\'t reach the server',
  '開けませんでした': 'Couldn\'t open it',
  'このリンクはあと {count} 回開けます。': 'This link can be opened {count|more time|more times}.',
  'このリンクはもう開けません。必要なら今のうちに控えてください。': 'This link can\'t be opened again. If you need the content, save it now.',
  'コピー': 'Copy',
  '{label}をコピー': 'Copy {label}',
  'コピーしました': 'Copied',
  'コピーできませんでした。値を選んで写してください': 'Couldn\'t copy. Select the value and copy it yourself',
  'この画面を読み直すと鍵が消えます。受け取った元のリンクをもう一度開いてください。': 'Reloading this page drops the key. Open the original link you received again.',
  'ユーザー名': 'Username',
  'パスワード': 'Password',
  'メモ': 'Notes',
  'ワンタイムパスワードの秘密鍵': 'One-time code secret key',
  // Errors of share-format.js
  'リンクの形が壊れています': 'The link is damaged',
  '合言葉の設定が読めません': 'Can\'t read the passphrase settings',
  'このリンクは開けません（期限切れ・使い切り・取り消し済み）': 'This link can\'t be opened (expired, used up, or revoked)',
  '鍵か合言葉が違います': 'The key or passphrase is wrong',
  '試す回数が多すぎます。しばらく待ってください': 'Too many attempts. Wait a while',
  '置き場が応えません ({status})': 'The server isn\'t responding ({status})',
  'リンクの # の後ろが欠けています': 'The part of the link after # is missing',
  '合言葉を入れてください': 'Enter the passphrase',
  '中身を復号できません': 'Can\'t decrypt the content',
  '中身の形が読めません': 'Can\'t read the format of the content',
}

export const locale = typeof navigator !== 'undefined' && /^ja\b/iu.test(navigator.language) ? 'ja' : 'en'

/** English also writes {count|time|times}: the number, then the word for one or for any other number. */
export function text(japanese, values = {}) {
  const chosen = locale === 'ja' ? japanese : ENGLISH[japanese] ?? japanese
  return chosen.replace(/\{(\w+)(?:\|([^{}|]*)\|([^{}|]*))?\}/gu, (whole, name, one, many) => {
    if (!(name in values)) return whole
    return one === undefined ? String(values[name]) : `${values[name]} ${Number(values[name]) === 1 ? one : many}`
  })
}

const FIELD_NAMES = new Map([['username', 'ユーザー名'], ['password', 'パスワード'], ['url', 'URL'], ['notes', 'メモ'], ['totp', 'ワンタイムパスワードの秘密鍵']])

/** The sender's language is written in the link; the reader sees the field name in their own. */
export const fieldName = item => FIELD_NAMES.has(item.kind) ? text(FIELD_NAMES.get(item.kind)) : item.label

/** The sentence of a ShareOpenError, which can end with the HTTP status of the server. */
export function errorText(message) {
  const status = /^置き場が応えません \((\d+)\)$/u.exec(message)
  return status ? text('置き場が応えません ({status})', { status: status[1] }) : text(message)
}

/** Translates the words written in receiver.html. */
export function translatePage(root) {
  document.documentElement.lang = locale
  document.title = text(document.title)
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
  while (walker.nextNode()) {
    const node = walker.currentNode
    const words = node.data.trim()
    if (words) node.data = node.data.replace(words, () => text(words))
  }
}
