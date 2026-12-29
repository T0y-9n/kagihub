/**
 * What a failure code means and what to do about it, in English and Japanese.
 * Every text is fixed: no value, name, address or path from the request is ever put in.
 */
const EXPLANATIONS: Record<string, readonly [english: string, japanese: string]> = {
  VAULT_LOCKED: ['The vault is locked. Unlock it in KagiHub and try again.', '金庫がロックされています。鍵ハブで解錠してから、もう一度実行してください。'],
  LOCKED: ['The vault is locked. Unlock it in KagiHub and try again.', '金庫がロックされています。鍵ハブで解錠してから、もう一度実行してください。'],
  CREDENTIAL_NOT_FOUND: ['No item matches that name or ID.', 'その名前または ID に合う項目がありません。'],
  FIELD_NOT_FOUND: ['The item does not have that field.', 'その項目には、指定された欄がありません。'],
  AMBIGUOUS_CREDENTIAL: ['More than one item matches. Use the ID that "kv list" shows.', '複数の項目が当てはまります。kv list に出る ID で指定してください。'],
  PERMISSION_DENIED: ['The request was refused in KagiHub.', '鍵ハブの画面で断られました。'],
  APPROVAL_TIMEOUT: ['Nobody approved the request in time. Try again and approve it in KagiHub.', '時間内に許可されませんでした。もう一度実行し、鍵ハブの画面で許可してください。'],
  BROKER_UNREACHABLE: ['KagiHub is not answering. Start the KagiHub desktop app and try again.', '鍵ハブにつながりません。鍵ハブのデスクトップを起動してから、もう一度実行してください。'],
  BROKER_TIMEOUT: ['KagiHub took too long to answer. Try again in a moment.', '鍵ハブの返事が時間内に来ませんでした。少し待って、もう一度実行してください。'],
  BROKER_UNAVAILABLE: ['This cannot be used with the way the broker is running now.', '今のブローカーの動かし方では、この操作は使えません。'],
  BROKER_UNAUTHORIZED: ['KagiHub did not accept the connection key. Check that the key belongs to the KagiHub that is running.', '鍵ハブが接続用の鍵を受け付けませんでした。いま動いている鍵ハブの鍵かどうかを確かめてください。'],
  BROKER_IDENTITY_MISMATCH: ['The program that answered could not prove it is KagiHub. Nothing was sent to it.', '返事をしたプログラムが、鍵ハブだと確かめられませんでした。内容は送っていません。'],
  BROKER_RESPONSE_IDENTITY_MISMATCH: ['The answer could not be proven to come from KagiHub, so it was not used.', '返事が鍵ハブからの物だと確かめられなかったので、使いませんでした。'],
  BROKER_REPLY_INVALID: ['The answer could not be read. Another program may be using the port of KagiHub.', '返事を読み取れませんでした。鍵ハブのポートを、ほかのプログラムが使っているかもしれません。'],
  INVALID_DAEMON_RESPONSE: ['The answer could not be read. KagiHub and this command may be different versions.', '返事を読み取れませんでした。鍵ハブとこのコマンドの版が違うかもしれません。'],
  BROKER_RESPONSE_TOO_LARGE: ['The answer was larger than allowed, so it was not used.', '返事が上限より大きかったので、使いませんでした。'],
  BROKER_PORT_INVALID: ['KV_BROKER_PORT must be a number from 1 to 65535.', 'KV_BROKER_PORT は 1 から 65535 までの数で指定してください。'],
  DELIVERY_FAILED: ['The value could not be handed over. Try again.', '値を受け取れませんでした。もう一度実行してください。'],
  APP_NOT_PAIRED: ['This connection is no longer allowed in KagiHub. Run the command again to ask for it.', 'この接続は鍵ハブで許可されていません。もう一度実行して、許可を求めてください。'],
  APP_IDENTITY_MISMATCH: ['The program that called is not the one that was allowed in KagiHub.', '呼び出したプログラムが、鍵ハブで許可した物と違います。'],
  RATE_LIMITED: ['Too many requests in a short time. Wait a moment and try again.', '短い時間に要求が多すぎます。少し待って、もう一度実行してください。'],
  REQUEST_QUEUE_FULL: ['Too many requests are waiting. Answer them in KagiHub first.', '待っている要求が多すぎます。先に鍵ハブで答えてください。'],
  REQUEST_NOT_FOUND: ['That request does not exist or has expired.', 'その要求は無いか、期限が切れています。'],
  INVALID_REQUEST: ['KagiHub did not accept the form of the request.', '鍵ハブが、要求の形を受け付けませんでした。'],
  INVALID_LOGIN_TARGET: ['The address must be an HTTPS URL without a user name or password in it.', 'URL は、利用者名やパスワードを含まない HTTPS の物を指定してください。'],
  DEST_INVALID: ['The destination must have the form user@host:/absolute/path.', '配置先は user@host:/絶対パス の形で指定してください。'],
  CONFLICT: ['The same operation key was already used for a different request.', '同じ operation key が、違う内容の要求に使われています。'],
  INVALID_CLI_LAUNCHER_FRAME: ['The launcher did not pass the connection key correctly. Start kv from its shortcut or reinstall KagiHub.', '起動用のプログラムから、接続用の鍵を正しく受け取れませんでした。kv を起動し直すか、鍵ハブを入れ直してください。'],
  SSH_REPLY_INVALID: ['The answer to the SSH check could not be read.', 'SSH の確認の返事を読み取れませんでした。'],
  HTTPS_REPLY_INVALID: ['The answer to the HTTPS check could not be read.', 'HTTPS の確認の返事を読み取れませんでした。'],
  ENV_REPLY_INVALID: ['The answer to the environment check could not be read.', '環境の確認の返事を読み取れませんでした。'],
  INVALID_ARGUMENTS: ['The arguments are not right. The README of the broker lists the commands.', '引数が正しくありません。コマンドの一覧はブローカーの README に在ります。'],
  INVALID_CONFIGURATION: ['A setting of the broker is missing or wrong.', 'ブローカーの設定が足りないか、正しくありません。'],
  INTERNAL_ERROR: ['Something unexpected went wrong. The line below names the place in the program.', '予想していない失敗が起きました。下の行は、プログラムの中の場所です。'],
}

/** The two lines that explain a code, or an empty string for a code without an explanation. */
export function explainFailure(code: string): string {
  const known = EXPLANATIONS[code] ?? (
    /^BROKER_(?:CHALLENGE_)?HTTP_\d+$/u.test(code)
      ? ['KagiHub answered with an error. The number is the HTTP status.', '鍵ハブが失敗を返しました。数字は HTTP の状態です。']
      : code.startsWith('INVALID_BROKER_CHALLENGE:')
        ? ['The first answer was not valid. Check the clock of this PC and that KagiHub is up to date.', '最初の返事が正しくありませんでした。この PC の時計と、鍵ハブの版を確かめてください。']
        : null)
  return known ? `${known[0]}\n${known[1]}\n` : ''
}
