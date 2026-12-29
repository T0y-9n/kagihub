# Key Vault AI資格情報ブローカー

Key VaultのChromium拡張と、ローカルで動くAIクライアントの間に置く最小権限brokerです。常駐daemonが`127.0.0.1`専用HTTP bridgeを持ち、MCPのSTDIO proxyはAIクライアントから必要時だけ起動します。

AIへ資格情報を渡す機能ではありません。登録済みのローカルアプリ (例: Mail-Thunder) へは、拡張popupでの1回承認を経て拡張から直接handoffできます (後述「ローカルアプリ handoff契約」)。AIが受け取れるのは、現在のHTTPSまたは拡張で明示確認するLAN HTTPタブに対する短命handle、サイトorigin、`candidate-1` のような匿名ラベル、一致理由、失効時刻、承認状態だけです。ID、IDのマスク、パスワード、token、Vaultのentry ID、名称、所属Space、完全パス、暗号EnvelopeはMCPへ出ません。

## セットアップ

Node.js 20.11以降を使用します。

```powershell
cd broker
npm install
npm run build
npm run token:generate
```

最後のコマンドは32-byte Base64URL tokenを1行だけ出力します。tokenをチャットやログへ貼らず、開発で起動するbrokerとMCPクライアントの環境変数だけに設定してください。拡張へは貼りません（後述「拡張とのつなぎ方」）。build後は `node dist/generate-token.js` でも生成できます。

環境変数:

- `KV_BROKER_TOKEN`: 必須。paddingなしの32-byte Base64URL（43文字）
- `KV_BROKER_PORT`: 任意。既定 `7341`
- `KV_BROKER_EXTENSION_ORIGIN`: 推奨。例 `chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- `KV_SERVER_INSTALL_IDENTITIES`: 任意。配置先（Linux）のホストをSSH秘密鍵の絶対パスに対応させるJSONオブジェクト。
- `KV_SERVER_INSTALL_DEDICATED_DESTINATIONS`: 任意。Windows で専用鍵を使う配置先の完全な指定（`利用者@ホスト:/絶対パス`）を JSON 配列で設定する。移行中は同じホストの既存鍵で専用公開鍵を追加し、専用鍵で認証してから配置する。
- `KV_SERVER_INSTALL_REQUEST_TTL_MS`: 任意。配置依頼の期限。既定は30000ミリ秒、指定範囲は1〜120000ミリ秒。
- `KV_SERVER_INSTALL_SSH_TIMEOUT_MS`: 任意。SSHの時間制限。既定は20000ミリ秒、指定範囲は1〜120000ミリ秒。

Windows デスクトップ配布版では、セットアップが上記3項目のコンピューター環境変数を
共通データフォルダーの `Ryuko.KeyVault/server-install.json` に移します。設定が無い場合は
既定値を使います。移行済みのファイルは再インストールで上書きしません。接続台帳は
これまでの利用者用の場所から読み続けます。開発用と独立起動では、引き続き環境変数を使います。

Edge 151の実ブラウザE2Eでは、JSON POSTにextension Originが付き、challenge GETには付かない場合があります。challengeは`client=extension`をproofへ束縛し、実requestのPOSTではexact extension Originを必須にします。local processは`client=local`へ分離しOriginを拒否します。参考: [Chrome Extensionsのcross-origin network requests](https://developer.chrome.com/docs/extensions/develop/concepts/network-requests)、[Chromiumのextension fetch headerテスト](https://chromium.googlesource.com/chromium/src/+/master/chrome/browser/extensions/fetch_apitest.cc)

MCPクライアントからの起動は、入れ方で変わります。

- Windows デスクトップ配布版: `C:\Program Files\Key-Vault\runtime\node.exe` に `C:\Program Files\Key-Vault\broker\dist\windows-mcp-launcher.js` を渡して起動します。環境変数は要りません。Key Vault 本体が動いている必要があります。配布版の `index.js` と `daemon.js` は、Key Vault 本体以外から起動すると終了コード 78 で終わります。
- 開発: `node <絶対パス>/broker/dist/index.js` をSTDIO serverとして起動し、上記環境変数を渡します。この形はサーバーへの配置の係を持たないので、`credentials.install_to_server` は必ず `BROKER_UNAVAILABLE` を返します。配置を試す時は `daemon.js` を起動し、MCPクライアントからは `node <絶対パス>/broker/dist/mcp-proxy.js` を起動します。

起動プロセスのstdoutはMCPフレーム専用です。固定文の稼働ログとエラーだけをstderrへ出し、HTTP request、metadata、handle、tokenはログしません。

## MCP tools

道具は 8 つです。どれも資格情報の値を返しません。

| 道具 | 引数 | すること |
|---|---|---|
| `credentials.search_candidates` | `query` | 開いているタブのoriginに登録済みの候補だけを言葉で探す。handleは作らない |
| `credentials.candidates_for_active_tab` | なし | 同じ候補を並べ、入力に使う一回限りのhandleを返す |
| `credentials.request_fill` | `handle` | 候補の入力を頼む。拡張で人が承認する |
| `credentials.request_login` | `targetUrl`、`entryPath`（任意）、`target`（任意） | HTTPSのログインを頼む |
| `credentials.request_card_fill` | `host`、`merchant`、`amount`、`currency`（どれも任意） | 開いているHTTPSの支払い画面へのカードの入力を頼む。拡張で人が店・金額を確かめ、カードを選ぶ |
| `credentials.use` | `entryRef`、`operationKey`（任意） | 共有された資格情報を1回使うよう頼む |
| `credentials.install_to_server` | `dest`、`entryHint`（任意）、`operationKey`（任意） | 秘密の値をサーバーのファイルへ置くよう頼む |
| `credentials.request_status` | `requestHandle` | 上の依頼の状態を見る |

`request_login` と `credentials.use` は、brokerが `PENDING_EXECUTION` で受け付けるだけで、今の拡張にはこの2つを実行する処理がありません。実行されなければ60秒で失効します。

### 候補を探す

`credentials.search_candidates` は `none`、`single`、`multiple` のどれかと、匿名ラベル、当たった理由（`title`、`alias`、`purpose`、`host`）を返します。

```json
{ "state": "single", "candidates": [{ "candidateLabel": "candidate-1", "reasons": ["title"] }] }
```

`credentials.candidates_for_active_tab` は、拡張が最後に登録したactive tabのoriginと完全一致する候補を最大10件返します。

```json
{
  "candidates": [
    {
      "handle": "<opaque-32-byte-base64url>",
      "siteOrigin": "https://example.com",
      "candidateLabel": "candidate-1",
      "matchReason": "exact_origin",
      "expiresAt": 1786670000000
    }
  ]
}
```

handleは60秒以内かsession失効まで有効で、一度だけ使用できます。AIがURLを指定してVault全体を探索するtoolはありません。

### 頼んで、状態を見る

`credentials.request_fill` はhandleを一度だけ消費し、人の承認を待つrequestを作ります。入力はまだ実行しません。

```json
{
  "requestHandle": "<opaque-status-handle>",
  "status": "PENDING_LOCAL_APPROVAL",
  "expiresAt": 1786670000000
}
```

返った `requestHandle` を `credentials.request_status` へ渡します。状態は `PENDING_EXECUTION`、`PENDING_LOCAL_APPROVAL`、`EXECUTING`、`FILLED`、`DENIED`、`FAILED`、`EXPIRED`、`ABORTED` のいずれかです。入力とログインのrequestは最大60秒で、終端状態は一度取得すると破棄されます。

- `credentials.request_login` の `target` は `chrome_extension` が既定です。`desktop_browser` は、文字を受け取る窓を確かめられないため `DESKTOP_LOGIN_UNAVAILABLE` で断ります。
- `credentials.request_card_fill` は、`host` が開いているページと違えば `PAYMENT_MISMATCH` で断ります。注文の送信はしません。
- `credentials.use` は同じ `operationKey` の再送に同じrequestを返します。省くと毎回新しい依頼になります。

### サーバーへの配置

`credentials.install_to_server` の `dest` は `利用者@ホスト:/絶対パス` で、人が金庫に書いた配置先でなければなりません。結果は `requestHandle`、`status`、`resultCode` だけです。

配置先は **Linux** に限ります。配置先で `flock`（util-linux）と `mv -fT`（GNU coreutils）を使うので、macOS、BSD、Windowsのサーバーへは置けません。

## HTTP bridge契約

`Authorization`やraw tokenをHTTPへ送る互換経路はありません。保護routeは次の順で相互認証します。

- 接続先と `Host` は厳密に `127.0.0.1:<KV_BROKER_PORT>`
- clientはrandom `clientNonce`付きで`GET /v1/auth/challenge?client=extension|local&clientNonce=...`だけを先に送る
- daemonはboot ID・一回限りchallenge・10秒の失効時刻を返し、tokenによる`serverProof`を検証できるまでclientは実request、body、request MACを送らない
- request proofはclient kind、boot ID、両nonce、失効時刻、method、percent encodingを含むexact path/query、送信body SHA-256へ束縛する
- daemonはchallengeを副作用前にatomic consumeし、responseもstatusとexact body SHA-256へ束縛したproofを返す。clientはproof確認後だけ応答を使う
- `Authorization` header、重複proof header、期限切れ・再利用challenge、別client kind、body/query/status改変を拒否する
- `KV_BROKER_EXTENSION_ORIGIN` 設定時、extension POSTは同一の `Origin`。local routeはOriginなし
- POSTは `Content-Type: application/json`

canonical codecは各UTF-8 fieldを`byteLength:value`で連結し、HMAC-SHA-256を使います。未認証challengeは最大128件で、TTL切れを掃除し、上限では拒否します。64 KiBを超えるbody、forwarded系header、余分なJSON field、公開HTTP origin、path/queryを含むoriginを拒否します。HTTPはRFC1918、loopback、`.local`、単一ラベルだけを受理します。CORS許可headerやredirectは返しません。

### Session登録

`POST /v1/session`

```json
{
  "activeTab": {
    "origin": "https://example.com",
    "tabId": 123,
    "windowId": 7,
    "documentId": "extension-document-id"
  },
  "entries": [
    {
      "id": "extension-local-credential-id",
      "origins": ["https://example.com"]
    }
  ],
  "expiresAt": 1786670000000
}
```

`entries` は最大10件で、各 `origins` はactive tabと完全一致するoriginを1件だけ含めます。拡張はVault全体のorigin一覧ではなく、現在のactive tabに一致済みの候補だけを送ります。`id` は拡張が自分のsecret sessionを引くためのローカル識別子で、MCPへは返りません。brokerはcredentialの本文や表示metadataを受け付けません。新sessionを登録すると古いactive-tab sessionとそのhandle/requestを失効させます。sessionは要求値または15分の早い方で失効します。

応答 `201`:

```json
{ "sessionId": "<broker-session-id>", "expiresAt": 1786670000000 }
```

### Session失効

`POST /v1/session/{sessionId}/revoke`、bodyは `{}`、応答は `204` です。Vault lock、active tab変更、拡張停止時に呼びます。

### 承認待ち取得

`GET /v1/requests/pending?sessionId={sessionId}`

```json
{
  "requests": [
    {
      "requestId": "<broker-request-id>",
      "sessionId": "<broker-session-id>",
      "credentialId": "extension-local-credential-id",
      "activeTab": {
        "origin": "https://example.com",
        "tabId": 123,
        "windowId": 7,
        "documentId": "extension-document-id"
      },
      "createdAt": 1786669940000,
      "expiresAt": 1786670000000
    }
  ]
}
```

拡張はこの段階で利用者へ、自分のsecret sessionにある完全パスとマスク済みIDを表示します。brokerのpendingを見ただけで自動承認してはいけません。

### 承認と入力結果

利用者が承認ボタンを押した直後、拡張はactive tabの `origin/tabId/windowId/documentId` を再検証し、次を送ります。

`POST /v1/requests/{requestId}/result`

```json
{ "sessionId": "<broker-session-id>", "status": "executing" }
```

応答 `200`:

```json
{ "executionToken": "<one-time-execution-token>" }
```

拡張は手元のsecret sessionから選択した値だけを対象フォームへ入力します。成功時:

```json
{
  "sessionId": "<broker-session-id>",
  "status": "filled",
  "executionToken": "<one-time-execution-token>"
}
```

拒否時は `PENDING_LOCAL_APPROVAL` から直接次を送ります。

```json
{ "sessionId": "<broker-session-id>", "status": "denied" }
```

失敗時は `executing` 後に、自由文ではなく定義済みcodeだけを送ります。

```json
{
  "sessionId": "<broker-session-id>",
  "status": "failed",
  "executionToken": "<one-time-execution-token>",
  "errorCode": "URL_MISMATCH"
}
```

`executionToken` は状態遷移のCAS tokenで、一回限りです。承認待ちは同時3件まで、入力要求は1分5件までです。

## 拡張とのつなぎ方

tokenを人が拡張へ貼り付けることはありません。拡張は、デスクトップ配布版が登録したnative messaging host（`link.ryuko.keyvault.fill`）へ `{ "type": "broker.token" }` を送り、`{ "version": 3, "token": "<43文字 base64url>" }` を受け取ります。このtokenはbrokerのtokenから導いた拡張専用のもので、拡張用の経路だけを通れます。hostが答えない時は、間隔を空けて試し直します。

`POST /v1/auth/bootstrap` は、`Start-KeyVaultBroker.ps1` で起動する独立版のbrokerに残る口です。今の拡張は呼びません。

- デスクトップ配布版（`KV_BROKER_PROTECTED_BOOTSTRAP=1`）では常に `403 EXTENSION_UPDATE_REQUIRED`
- 応答 `200 { "version": 1, "token" }` はdaemon起動ごとに1回だけ。2回目以降と `KV_BROKER_EXTENSION_ORIGIN` 未設定時は404
- `Origin` が欠落または不一致、または接続元のプロセスがブラウザでなければ403（一回性は消費しない）
- pairing済みかどうかは、local clientの `GET /v1/auth/verify` が返す `extensionPaired` で分かります

## ローカルアプリのペアリング

ローカルアプリは、brokerのtokenを共有せず、アプリごとのtokenを受け取ります。

1. アプリが `POST /v1/apps/pair-request` へ `{ "appId", "displayName" }` を送ります。画面に番号を出すアプリは `"showsCode": true` を添えます。応答は `202` です。実行ファイルは本文から受け取らず、brokerが接続から観測します。観測できなければ `503 APP_IDENTITY_UNAVAILABLE` です。
2. 人が承認します。
3. アプリが `GET /v1/apps/pair-request/{pairingId}` で状態を見て、承認後にtokenを受け取ります。受け取る時に実行ファイルを測り直します。
4. 以後は `X-KV-App-Id` で名乗り、自分のtokenでchallenge認証をします。通れるのは自分のappIdの経路だけです。

配布版に組み込んだアプリは `POST /v1/apps/release-pair-request` を使います。

## ローカルアプリ handoff契約

ペアリング済みのローカルアプリ（例: Mail-Thunder）が、人の1回承認を経て資格情報を受け取る経路です。brokerは秘密値を扱わず、登録情報とhandoffの状態だけを持ちます。アプリ側 (local process) は `client=local` のchallenge認証、拡張側は `client=extension` のchallenge認証を使います。`Authorization` headerは従来どおり拒否します。

### アプリ登録 (local)

`POST /v1/apps/register`

```json
{
  "appId": "mail-thunder",
  "displayName": "Mail-Thunder",
  "deliverUrl": "http://127.0.0.1:43123/v1/keyvault/deliver",
  "deliverKeyB64": "<32-byte base64url>",
  "expiresAt": 1786670000000
}
```

`deliverUrl` は `http://127.0.0.1:<port>/...` だけを受理します (`localhost`、LAN、HTTPS、query付きは400)。登録は最大24時間で、再登録すると未完了handoffは `FAILED` になります。応答 `200 { "appId", "registeredAt", "expiresAt" }`。

### 候補要求 (local)

`POST /v1/apps/{appId}/handoff`

```json
{
  "requestId": "<uuid>",
  "purpose": "mail_account",
  "match": { "email": "user@example.com", "hosts": ["imap.example.com", "smtp.example.com", "example.com"] },
  "expiresAt": 1786670000000
}
```

応答 `202 { "handoffId": "<opaque>", "state": "PENDING_LOCAL_APPROVAL", "candidateCount": null }`。brokerは候補を知らないため `candidateCount` は `null` で、拡張が件数を報告した後の状態照会に載ります。handoffは最大120秒、同時pendingはアプリごとに3件・全体で15件、作成はアプリごとに1分5件・全体で25件、同じ `requestId` の再送は409です。未登録または期限切れのappIdは404です。

### 状態照会 (local)

`GET /v1/apps/{appId}/handoff/{handoffId}` → `200 { "state": "PENDING_LOCAL_APPROVAL" | "DELIVERED" | "DENIED" | "EXPIRED" | "FAILED", "candidateCount": <number|null>, "errorCode": <code|null> }`。`errorCode` は `FAILED` の時だけ入ります。終端状態は5分保持した後に消えます。

### 承認待ち取得と結果報告 (extension)

`GET /v1/apps/pending` → `{ "handoffs": [{ "handoffId", "appId", "displayName", "requestId", "purpose", "match", "createdAt", "expiresAt" }] }`

`POST /v1/apps/{appId}/handoff/{handoffId}/result`

- `{ "status": "seen", "candidateCount": 2 }` — 拡張が解錠Vaultで数えた件数だけを報告 (204)
- `{ "status": "approve" }` — 利用者が候補を選んで承認した直後。`200 { "deliverUrl", "deliverKeyB64", "executionToken", "expiresAt" }` を1回だけ返し、2回目は409
- `{ "status": "delivered", "executionToken" }` — 拡張が受け口へ直接配送し `{ "accepted": true }` を得た後 (204)
- `{ "status": "denied" }` — 拒否 (204)
- `{ "status": "failed", "executionToken", "errorCode": "DELIVER_UNREACHABLE" | "DELIVER_REJECTED" | "LOCKED" | "USER_CANCELLED" | "INTERNAL_ERROR" }`

配送そのものはbrokerを通りません。拡張が `deliverUrl` へ `X-KV-App` / `X-KV-Handoff` / `X-KV-Timestamp` / `X-KV-Signature = base64url(HMAC-SHA256(deliverKey, handoffId + "\n" + timestamp + "\n" + body))` 付きでPOSTします。

## セキュリティ境界

- HTTP serverは `127.0.0.1` にだけbindします。proxy配下やLAN公開を前提にしません。
- 候補はscheme・ASCII host・portが一致するoriginだけです。公開HTTP、subdomain、base-domain、path/query指定は扱いません。LAN HTTPの許可判定は拡張と共有fixtureで検証します。
- 単一ラベルのLAN名はDNS rebindingの残存リスクがあります。brokerはoriginを拡張せず、拡張popupが対象originの追加警告と一回承認を要求します。
- browser secret、Vault復号鍵、EnvelopeをbrokerのメモリやHTTPへ渡しません。
- active tab session、candidate handle、request、execution tokenは再起動、lock、tab epoch変更、期限切れで無効になります。
- ローカルアプリhandoffでも秘密値はbrokerを通りません。brokerが持つのは登録済みアプリの `deliverUrl` / HMAC鍵とhandoffの状態だけで、鍵は承認時に拡張へ1回だけ渡します。
- brokerは利用者承認UIを持ちません。承認UI、実行直前のtab/document再検証、秘密値の選択と入力は拡張の責任です。
- このディレクトリの実装だけでは既存拡張との接続は完了しません。拡張側が本契約を実装して初めてend-to-endで動作します。

### アプリの署名 (local)

ペアリング済みのアプリは、人が読んで認めた文への署名を受け取れます。金庫の項目は使いません。登録の時に `"deliveryProtocol": 2`（暗号の配送）が要ります。

`POST /v1/apps/{appId}/handoff`

```json
{
  "requestId": "<uuid>",
  "purpose": "app_signature",
  "message": "注文 42 を確定する\n合計 1,200 円",
  "expiresAt": 1786670000000
}
```

`match`・`target`・`apiMatch` を付けると400です。`message` は人が読める文だけで、JSONの文字列にして4096バイトまで。前後の空白、改行 (LF) とタブ以外の制御文字、見えない文字、向きを変える文字、普通の空白と全角の空白以外の空白、右から左へ書く文字（ヘブライ文字・アラビア文字など）、1 字に 4 つ以上重ねた記号は400です。絵文字のうち、つなぎの文字や字形の指定を含む物も受けません。

承認は鍵ハブのデスクトップの窓だけで、毎回人が行います。人が署名しないで閉じると、handoffの状態は `DENIED` になります。渡される本文は次の形です。

```json
{
  "requestId": "<uuid>",
  "handoffId": "<opaque>",
  "purpose": "app_signature",
  "signature": {
    "algorithm": "Ed25519",
    "publicKey": "<32 バイトの base64url>",
    "signedAt": 1786669990000,
    "messageSha256": "<小文字の 16 進>",
    "value": "<64 バイトの base64url>"
  }
}
```

確かめ方: 自分が送った `appId`・`requestId`・`message` から次のバイト列 (UTF-8、各行の終わりはLF、最後の行にもLF) を作り、`publicKey` と `value` を標準のEd25519で検証します。返ってきた `messageSha256` は使わず、自分で計算してください。

```text
key-vault-app-signature-v1
<appId>
<requestId>
<signedAt>
<message の SHA-256 (小文字の 16 進)>
```

`publicKey` はアプリと金庫の組ごとに決まります。初めて受け取った時に保存し、次からは同じかを確かめてください。利用者が解錠の鍵を変えると公開鍵も替わるので、違った時は利用者に確かめてから登録し直します。黙って入れ替えないでください。

## 検証

```powershell
npm test
npm run build
npm run lint
npm run audit
```

テストはtoken検証、origin制約、秘密field拒否、handleの一回性/TTL、queue/rate limit、状態遷移、MCP公開toolと非漏洩、loopback HTTP認証・Host・Origin・64 KiB制限、ローカルアプリhandoff (loopback限定の登録、同一テストプロセス内の実TCP受け口へのHMAC署名配送と一回性、期限切れ) を確認します。
