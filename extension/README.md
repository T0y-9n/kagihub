# 鍵ハブの自動入力拡張（Chrome・Edge・Firefox）

この拡張は、解錠済みの鍵ハブから最大15分のセッションとして受け取った資格情報を、現在のHTTPSページまたは明示確認したLAN内HTTPページへ入力します。値は `chrome.storage.session` のtrusted contextだけに保持され、content scriptへは利用者が選択した1件だけを渡します。フォームは送信しません。

## 開発版の読み込み

1. Chrome/Edgeで拡張機能の開発者モードを有効にします。
2. 「パッケージ化されていない拡張機能を読み込む」でこの `extension` フォルダを選びます。
3. 拡張の「詳細」から「拡張機能のオプション」を開き、鍵ハブのオリジンを登録します。
4. 表示された拡張機能IDを鍵ハブのアプリ側へ登録します。

設定画面に登録する鍵ハブのURLは、パスを含まないアプリのoriginです。例: `https://vault.example.com`。開発時だけ`http://localhost:<port>`または`http://127.0.0.1:<port>`を使用できます。

拡張popupはツールバーのアイコンから開けます。KeePass風Auto-Typeは `Alt+Shift+K` です。Chrome/EdgeのCommands APIはAltGrとの衝突を避けるため`Ctrl+Alt`の組合せを許可せず、検証した`Ctrl+Shift`候補と`Alt+Shift+A`もブラウザ予約キーと競合して登録されなかったため、KeePassネイティブ版の`Ctrl+Alt+A`とは異なります。`Alt+Shift+K`はEdge 151の`commands.getAll()`と実フォーム入力で登録・動作を確認しています。HTTPSで一致候補が1件かつ通常のログインフォームを一意に判定できた場合だけ、その場でIDとパスワードを入力します。候補が複数、LAN内HTTP、フォームが曖昧な場合はpopupで確認します。ブラウザの拡張ショートカット設定で変更できます。

通常フォーム判定に失敗した場合は、PWAで復号・core検証済みの保存済み宣言型macroへフォールバックします。ルールは暗号化金庫へ保存され、解錠中の15分sessionだけで拡張へ渡ります。拡張もDSLとHTTPSの`exact`／非root `path-prefix` scopeを再検証し、一致する有効ルールが1件だけの場合に実行します。active elementまたは一意な可視フォームを起点に`USERNAME`／`PASSWORD`／`TOTP`／`TAB`／`WAIT`をstep実行し、各stepの前後でactive tab、top document、URLを再確認します。`TOTP`は項目に登録した`otpauth://` seedから拡張内でRFC 6238コードを生成して入力します。複数ルール、focus変更、field不一致、期限切れでは入力を止めます。

多段ログインは`{ENTER}`／`{NEXT}`で段を区切ります。各段のfield入力を終えると拡張popupに「この画面で送信します (origin・何段目・Enter/次へ)」を表示し、人が「送信」を1クリックした場合だけその段を送信します。送信後は、ルールのoriginと項目に登録したIdP origin (例`https://accounts.google.com`) の集合内で、同一tab・同一documentのSPA遷移、document差し替え、承認した遷移で開いたwindowだけを追って次段のfieldを再検出します (段は最大4、全体60秒)。承認origin外への遷移、追跡外のwindow、対象不明のformでは停止します。人の1クリックのない送信、任意キー、JavaScriptは行いません。DOM値や資格情報をAIへ送ってルールを生成する機能は未実装です。将来もAIへ渡すのは値を除いた構造上の候補だけとし、利用者がルール内容を確認して保存した後だけ有効化します。

## デスクトップ版とつなぐ

拡張の設定の「デスクトップとつなぐ」を押すと、両方の画面に6桁の番号が出ます。同じ時だけ、拡張で「同じ番号です」、デスクトップで「OK」を押します。つなぐのは拡張1つにつき1回です。
つないだ後は、デスクトップを解錠している間だけ拡張も解錠されます。拡張は、つないだデスクトップの鍵で署名された返事だけを受け取ります (`desktop-trust.js`・`desktop-connection.js`)。
番号の無い古い版どうしのつながりは引き継ぎません。両方を新しくしてから、つなぎ直してください。

## Firefox

同じ `extension` のコードから、Firefox 用の写しを作ります (`npm run build:firefox-extension` → `artifacts/firefox-extension/`)。違うのは manifest だけです。

- 背景は service worker ではなく `background.scripts` (module) で動きます。`world: "MAIN"` の content script のため、Firefox 128 以上です。
- アドオンの ID は `{6f1c2a4e-9d3b-4c7e-8a15-2b9e0d4f7c31}` です。デスクトップ版は Native Messaging の host を `HKCU\Software\Mozilla\NativeMessagingHosts\link.ryuko.keyvault.fill` にも登録し、`allowed_extensions` にこの ID だけを書きます。
- Firefox の拡張の origin は入れるたびに変わる `moz-extension://<UUID>` なので、broker の HTTP の bootstrap (origin を固定して照らす) は使えません。代わりに、Firefox がこの ID のためだけに起こした native host から連携トークンを受け取ります (`broker.token`)。broker は、トークンで署名した要求に限って `moz-extension://` の Origin を通します。bootstrap は Chromium だけのままです。
- 開発版は `about:debugging` の「一時的なアドオンを読み込む」で `artifacts/firefox-extension/manifest.json` を選びます。常に入れておくには Mozilla の署名 (AMO) が要ります。

実ブラウザの試験は `KV_FIREFOX_SSH_TARGET=<ssh の行き先>` (firefox と geckodriver が在る機械) を付けて `npm run test:e2e:firefox`。broker はこの機械で動き、SSH のトンネルで同じポートを向こうの 127.0.0.1 へ渡します。

## セキュリティ境界

- 設定したアプリオリジンと完全一致する外部メッセージだけを受理します。
- Webページには候補や秘密値を直接公開しません。
- scheme・ホスト・ポートが一致しない資格情報を入力しません。公開HTTPは常に拒否します。
- HTTPを許可するのはRFC1918、loopback、`.local`、単一ラベルのLANホストだけです。対象originと平文通信の警告をpopupへ表示し、その場で追加承認した1回だけ入力します。
- `http://base-1:9999`のような単一ラベル名はDNSの参照先が変わる危険を拡張だけでは除けません。警告に表示されたoriginとブラウザのURLを毎回確認してください。
- HTTPSのページでは、入力欄の候補・パスキー・確認コード・「…でログイン」の案内のためのcontent scriptが、ページを開いた時から動きます。それ以外のページへは、拡張のポップアップかショートカットキーを使った時の `activeTab` 権限で、そのタブにだけ注入します。
- セッションは最大15分で失効し、アプリのロック通知でも削除します。

Android、iOSのブラウザは対象外です。

## ローカルAIブローカー連携

オプション画面で利用者が明示的に有効化した場合だけ、`http://127.0.0.1:7341`のローカルbrokerへ接続します。`localhost`や別ホストは許可しません。32-byte Base64URL連携トークンは`storage.local`だけに保存し、ブラウザ同期は使用しません。

- brokerへ登録する情報は拡張内部credential ID、許可済みのexact origin、期限だけです。件名、共有/個人、完全パス、IDのマスク表示、ID本文、パスワードは送りません。
- AIへはbroker handleと一般化された候補だけを返します。秘密値やDOM入力値は返しません。
- 完全パスとマスクIDは、PWAから受け取った短時間セッションを使って拡張popup内だけに表示します。
- 利用者が対象タブ上でpopupを開き、「1回だけ入力」を実際に押した場合だけ入力します。表示時と入力直前にタブ、トップdocument ID、scheme・host・portを再検証します。LAN HTTPでは追加チェックも必須です。
- cross-origin iframe、公開HTTP、非表示/無効フィールド、複数フォームで対象を一意に決められない場合は入力しません。フォームのsubmit・ボタンクリック・Enter送信は、多段ログインの`{ENTER}`／`{NEXT}`を段ごとに拡張popupで1クリック承認した場合にだけ行い、それ以外では行いません。
- ロック、失効、拒否、URL不一致、入力完了でpending handleを破棄し、brokerへ秘密を含まない結果だけを返します。

### 残存する操作上の注意

ブラウザを操作できる別のComputer Use型AIが拡張popupの承認ボタン自体をクリックする可能性は、拡張だけでは完全に判別できません。popupには対象オリジン、完全パス、マスクID、入力項目を表示するため、利用者は内容を確認し、自分が依頼していない入力を拒否してください。

## AI brokerの起動と接続

1. [brokerの手順](../broker/README.md)で32-byte Base64URL tokenを生成し、brokerを起動します。
2. 拡張の接続設定で「AI入力連携」を有効にし、`http://127.0.0.1:7341`と同じtokenを保存します。
3. broker起動時の`KV_BROKER_EXTENSION_ORIGIN`には、設定画面に表示されたIDを使い`chrome-extension://<拡張機能ID>`を指定します。
4. 鍵ハブを解錠して「ブラウザ自動入力」を接続します。対象タブでpopupを開くと、その許可済みoriginに一致する候補だけがbrokerへ匿名登録されます。

token、ID本文、パスワードをチャットへ貼らないでください。tokenは拡張の`storage.local`とbrokerを起動するMCPクライアントの環境変数だけへ設定します。

## 実ブラウザE2E

ワークスペース直下で次を実行します。テスト用の一時Edgeプロファイル、偽のHTTPS・LAN HTTP・公開HTTPログイン画面、テスト専用資格情報だけを使用し、終了時に削除します。

```powershell
npm run test:e2e:extension
```

このハーネスはbroker build、unpacked拡張、PWA外部メッセージ、MCP匿名候補、HTTPS承認、LAN HTTPの手動・AI追加承認、公開HTTP拒否、document/origin再検証、DOM入力、非submitまで通します。WindowsではEdgeを既定にします。別のChromium/Chrome for Testingを使う場合:

```powershell
$env:KV_E2E_CHROMIUM='C:\path\to\chrome.exe'
npm run test:e2e:extension
```

通常版Google Chrome 151は自動テスト用`--load-extension`を無視するため、Chromeでの確認は開発者モードから手動で読み込むか、Chrome for Testingを指定します。Edge 151では自動E2Eを実測済みです。

### Windows のネイティブホストからの隔離

試験は使い捨てプロファイルに拡張を複製し、複製した manifest から `key` を取り除きます。Chromium は複製先のパスから拡張 ID を決めます。ハーネスは実際に読み込まれた ID を確認し、製品の拡張 ID と同じなら試験を停止します。

インストーラーが登録する `link.ryuko.keyvault.fill` の Chromium 用マニフェストは、`allowed_origins` に製品の拡張 ID だけを載せます。Chromium は呼び出し元の拡張 ID をこの一覧と照合してからホストを起動します。一時プロファイルでも Windows のネイティブホスト登録は参照されるため、隔離は拡張 ID と許可一覧の組み合わせで成立します。

導入済みの端末で照合するときは、`HKCU` と `HKLM` の `Software\Google\Chrome`、`Software\Microsoft\Edge`、`Software\Chromium` の下にある `NativeMessagingHosts\link.ryuko.keyvault.fill` を、32ビットと64ビットの両方の表示で読みます。既定値が指すマニフェストの `allowed_origins` に製品の拡張 ID だけがあることを確認します。試験中に製品のホストを呼び出す必要はありません。

### PR4の保存候補を調べる3本の試験

何も指定しなければ、試験ごとに OpenSSL で localhost・127.0.0.1 の使い捨ての自己署名証明書（1 日）を作り、試験専用のブラウザーにはその鍵だけを信頼させます（`--ignore-certificate-errors-spki-list`。OS の証明書ストアには何も入れません）。`openssl` が PATH に要ります。HTTP で流したい時は `KV_E2E_TLS=http`（HTTPS 限定の試験は自分で飛ばします）。

別の証明書を使う時は、証明書チェーン（PEM）のパスを `KV_E2E_TLS_CERT`、対応する秘密鍵（PEM）のパスを `KV_E2E_TLS_KEY` に指定します。`KV_E2E_TLS_HOST` は証明書のサブジェクト代替名に含まれるホスト名です。省略時は `127.0.0.1` を使います。試験専用のブラウザープロファイルの中で指定ホストをループバックへ割り当てます。

`KV_E2E_CHROMIUM` に Google Chrome for Testing または Microsoft Edge の実行ファイルを指定し、ブラウザーごとに次のコマンドを実行します。

```powershell
node --test --test-concurrency=1 extension/e2e/password-capture-form.mjs extension/e2e/password-capture-key-owner.mjs extension/e2e/password-capture-rekey.mjs
```

証明書・鍵・ホストの3項目がすべて未設定なら、3本とも未実行と表示します。設定不備、証明書の検証失敗、ポップアップの操作失敗は試験失敗として報告します。
