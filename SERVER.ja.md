# 自分のサーバーで同期する

[最初のページへ](README.ja.md) ・ [English](SERVER.md)

サーバーのファイルはインストーラに入っていません。[ソースコード](https://github.com/T0y-9n/kagihub)の中に在ります。Node 版は `server/` と `deploy/`、PHP 版は `xserver/` です。

1 台の PC で使うだけなら、サーバーは要りません。同じ金庫を複数の端末で使いたい時だけ用意します。

発行元が動かしているサーバーはありません。あなたがサーバーの番地を入れるまで、同期の通信はしません。サーバーの管理者に見えるものは[プライバシー](PRIVACY.ja.md)に書いてあります。

## サーバーを選ぶ

| | 動かす場所 | データの置き場 |
|---|---|---|
| Node 版（`server/` と `deploy/`） | Docker が動く PC・NAS・クラウド | SQLite のファイル |
| PHP 版（`xserver/`） | 一般のレンタルサーバー。特定の会社のサーバーに限りません | MariaDB 10.2.3 以上。MySQL では動きません |

どちらも、ドメイン名と HTTPS が要ります。自動入力だけを渡す共有は、PHP 版でだけ使えます。鍵ハブの画面には値を出しませんが、入力した先のページからは、受けた人が読めます。詳しくは[安全のしくみ](SECURITY.ja.md)を見てください。

`xserver`・`key-vault-…`・`nas-authoritative` などの名前は、昔の名残です。特定の会社のサーバーや機械に限る意味はありません。

## 用意する物

| どちらに | 要る物 |
|---|---|
| 両方 | ドメイン名と、その HTTPS の証明書。API はドメイン直下の `/api` に置きます。`https://example.com/kagihub/api` のような番地では動きません。ドメインをほかで使っていたら、サブドメインを作ってください |
| Node 版 | Docker と Docker Compose（`docker compose` の命令）、HTTPS を受けるリバースプロキシ |
| PHP 版 | PHP 8.3 以上を勧めます。それより古い版は、安全の直しが出なくなったか、まもなく出なくなります。動くのは 8.1 以上です。ほかに、`sodium`・`openssl`・PDO MySQL の拡張。Web とコマンドの両方で要ります。同じサーバーでも版が違うことがあるので、`php -v` と `php -m` で確かめます |
| PHP 版 | SSH。最初の設定をコマンドで流すためです |
| PHP 版 | MariaDB 10.2.3 以上（確かめたのは 10.11）。MySQL だと分かれば、何も作らずに止まります |

## 1. アプリで設定ファイルを作る

1. 金庫を開き、表示を「詳細」に替えて、「同期設定」を開きます。
2. 「初めてサーバーを作る」を選び、同期 URL（例: `https://vault.example.com/api`）とほかの欄を入れます。
3. 「設定ファイルを作る」を押します。PHP 版なら「JSONを保存」、Node 版なら「サーバーの設定値をコピー」を使います。

設定ファイルには端末トークンが入っています。公開フォルダに置いたり、人に送ったりしないでください。

## 2a. Node 版

1. `server` と `deploy` のフォルダを、並べたままサーバーに写します。
2. `deploy` の中で `.env.example` を `.env` に写します。`KV_ALLOWED_ORIGINS` の行と、`KV_BOOTSTRAP_` で始まる行をすべて消し、コピーした設定値を末尾に貼ります。
3. `.env` は管理者だけが読めるようにします。
4. `deploy` の中で起動します。

   ```text
   docker compose --profile nas-authoritative up -d --build key-vault-sync
   ```

5. `127.0.0.1:8787` で待ち受けます。リバースプロキシ（Caddy・nginx・NAS に付いている物など）で、`https://vault.example.com/api/` を、道を変えずにここへ渡します。プロキシには、接続元の番地を `X-Forwarded-For` に足す設定も要ります。Caddy は初めから足します。nginx では `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` と書きます。

`.env` の `KV_TRUST_PROXY` は、だれが書いた `X-Forwarded-For` を信じるかの設定です。違う鍵を送り続ける相手を止めるために使います。

| 値 | 意味 |
|---|---|
| `1`（見本の値） | サーバーの前にプロキシが 1 台。2 台続くなら `2` |
| `127.0.0.1,172.16.0.0/12` | この番地のプロキシだけを信じる |
| `false` | プロキシなし。この欄を見ない |
| `true` | 相手が自分で書いた分も含めて全部信じる。前からの設置のために残した値で、数を書くほうを勧めます |

## 2b. PHP 版

PHP の `post_max_size` は `32M` 以上にします。

1. データベースと、そのデータベースだけを使える利用者を作ります。
2. `xserver` フォルダを、公開フォルダの**外**に置きます（例: `/home/example/key-vault-server`）。
3. 同じ場所で `config.example.php` を `config.local.php` に写します。データベースの情報を入れ、`allowed_origins` を `['https://tauri.localhost']` にします。これは、Windows のアプリが自分の画面に使っている番地です。
4. ドメインの公開フォルダに `api` を作ります。`xserver/deploy`（Node 版の `deploy` とは別です）から、`.htaccess` と、`index.php` に名を変えた `api-index.php.example` を置きます。`index.php` の中の道を、2 で置いた場所に直します。
5. 設定ファイルを公開フォルダの外に置きます。SSH でつなぎ、2 のフォルダに移って、1 回だけ流します。

   ```text
   cd /home/example/key-vault-server
   php bin/install.php /home/example/bootstrap.json
   ```

## 3. つなぐ

1. ブラウザで `https://vault.example.com/api/v1/health` を開き、`"status":"ok"` と出ることを確かめます。
2. アプリに戻り、「サーバーへ接続して同期」を押します。画面を閉じていたら、「前に作った設定ファイルを読み込む」で保存したファイルを選びます。
3. 「最初の設定の接続情報を入れ替えました」と出るまで待ちます。その後は、設定ファイルは使えなくなります。
4. PC とサーバーから設定ファイルを消します。Node 版は、`.env` から `KV_BOOTSTRAP_` で始まる行も消して、作り直します。

   ```text
   docker compose --profile nas-authoritative up -d --force-recreate key-vault-sync
   ```

サーバーの番地と端末トークンは、個人の金庫の鍵で暗号化して PC に残します。

## 守るために

- サーバーのデータも控えを取ってください。Node 版は Docker の `key-vault-data`、PHP 版はデータベースに入っています。
- Web 版の KagiHub も使うなら、その番地を許可に足します（`KV_ALLOWED_ORIGINS` にカンマ区切り、または `allowed_origins`）。「すべて許可」の `*` は使えません。

## 困った時

サーバーの記録には、要求の番号・誤りの種類・コードの中の場所が残ります。鍵や金庫の中身は残りません。

- Node 版: `deploy` の中で `docker compose --profile nas-authoritative logs key-vault-sync` を打ちます。
- PHP 版: レンタルサーバーの PHP のエラーログを見ます。`bin` の命令は、理由を画面に出します。

| こう出たら | 見る所 |
|---|---|
| `/api/v1/health` が開かない | Node 版はコンテナが動いているか、プロキシが `/api/` を道を変えずに渡しているか。PHP 版は `api` に `.htaccess` と `index.php` があるか |
| 404 | API がドメイン直下の `/api` にあるか |
| 500 | サーバーの記録にある理由。PHP 版は、まず `config.local.php` |
| `/health` は出るのに、つながらない（PHP 版） | `/api/v1/readiness` を開きます。PHP の拡張や表が足りなければ、そう出ます |
| 401 | 鍵が通っていません。設定ファイルが使い終わっているか、端末が失効しています |
| 403 | その端末に許されていない操作です。`Confirmed Owner signing key is required` と出たら、設定ファイルに署名の鍵がありません。サーバーを作る前に、今の版のアプリで設定ファイルを作り直します。もう使っているサーバーなら、`xserver/README.md` の `bind-owner-signing-key` を見ます |
| 429 | 同じ番地から、違う鍵が続けて届いています。1 分待ちます。続くなら、プロキシが `X-Forwarded-For` を足しているかを見ます。PHP 版は、プロキシの番地を `trusted_proxy_addresses` にも入れます |
| 「最初の設定の接続情報を入れ替えました」が出ない | まだ設定ファイルを消さないでください。もう一度「サーバーへ接続して同期」を押し、出た文を読みます |

## 確かめたこと

開発用の PC で、どちらの版でも、設定ファイルを作り、つないで同期するところまで確かめました。Docker の手順、MySQL、個々のレンタルサーバーや NAS では確かめていません。
