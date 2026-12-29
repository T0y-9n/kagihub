# PHP/MariaDB 同期API

> Setting up a server for the first time? Read [Sync through your own server](../SERVER.md). This page is a reference for the people who maintain the server.
>
> 初めて置く人は[自分のサーバーで同期する](../SERVER.ja.md)を読んでください。このページは、サーバーを保守する人のための資料です。`xserver` という名前は歴史的なもので、特定の会社のサーバーに限りません。

> `vault.example.com`・`example.com`・`/home/account` は架空の値です。自分のサーバーの値に読み替えてください。

Key Vaultの暗号化済みEnvelopeだけを保存・同期する、PHP 8 + MariaDB向け実装です。資格情報本文、DEK、User KEK、OMKの平文、金庫パスフレーズ、keyファイルは受け取りません。

## 公開URL契約

- API公開パス: `https://vault.example.com/api/v1`
- PWA/bootstrap packageに保存する `syncBaseUrl`: `https://vault.example.com/api`
- `syncBaseUrl` はAPIルート `/api` までです。クライアントがAPIバージョン `v1` を付加します。

`GET https://vault.example.com/api/v1/health` が `{"status":"ok"}` を返すことを配置後に確認します。

## 要件

- PHP 8.3以上を推奨（動くのは8.1以上。古い版は安全の直しが出なくなる）、`sodium`・`openssl`拡張あり（Webとコマンドの両方。レンタルサーバーでは、既定のコマンドの`php`が古い版で`sodium`も無いことがあります）
- PDO MySQL
- MariaDB 10.2.3以上のInnoDB（確認したのは10.11）。`ADD COLUMN IF NOT EXISTS`などMariaDB専用の書き方を使うため、MySQLでは動きません。`install.php`はMySQLを見つけると、表を作る前に止まります
- HTTPS
- XServerのSSH公開鍵認証

XServerではサーバーパネルからPHPバージョンを切り替えられます。Web実行とCLI実行のバージョンが異なる場合があるため、両方がPHP 8.1以上で`sodium`拡張を持つことを確認します。CLIはWebと同じ版を`/opt/php-<版>/bin/php`で名指しします。利用可能なバージョンはサーバーにより変わるため、配置時に[公式PHPバージョン案内](https://www.xserver.ne.jp/manual/man_program_php_ver.php)を確認してください。SSHはパスワード認証ではなく公開鍵認証です。[公式SSH設定手順](https://www.xserver.ne.jp/manual/man_server_ssh.php)に従って有効化します。

## 実配置（同一originのPWA + API）

PWAと同期APIは同じ `https://vault.example.com` で公開し、APIランタイムと秘密設定はDocumentRoot外へ分離します。

```text
/home/account/
├─ key-vault-releases/
│  └─ key-vault-YYYYMMDD-HHMM/               # 現行APIランタイム、非公開
│     ├─ schema.sql
│     ├─ src/
│     ├─ bin/
│     └─ public/index.php                    # 公開wrapperからrequireされる
├─ key-vault-shared/
│  └─ config.local.php                       # 現行秘密設定、mode 600
├─ key-vault-server/                         # 初回配置／旧release、非公開
├─ key-vault-backups/                        # DB backup、mode 700
└─ example.com/public_html/vault.example.com/  # DocumentRoot
   ├─ (PWAの静的ファイル一式。public/.htaccess と robots.txt を含む)
   └─ api/
      ├─ index.php                           # 絶対パスrequireだけの薄いwrapper
      └─ .htaccess                           # /api/v1/* をindex.phpへrewrite
```

初回配置ではリポジトリからの対応は次の通りです。`xserver/` 一式を非公開ランタイムへ転送した後、公開側にはwrapperとrewriteだけを置きます。既存本番の更新では4章のrelease方式を使い、稼働中directoryへ上書きしません。

```text
xserver/*                         -> /home/account/key-vault-server/
xserver/deploy/api-index.php.example
                                  -> .../vault.example.com/api/index.php
xserver/deploy/.htaccess          -> .../vault.example.com/api/.htaccess
```

初回配置の公開wrapper `api/index.php` は次の絶対パスrequireだけを行います。本番更新後は同じ形式のrequire先だけを、検査済みrelease directoryへatomicに切り替えます。

```php
<?php
declare(strict_types=1);
require '/home/account/key-vault-server/public/index.php';
```

`src/`、`bin/`、`schema.sql`、`config.local.php`、bootstrap JSONをDocumentRoot内へ置かないでください。リポジトリの `xserver/public/.htaccess` はランタイム単体配置用です。上記の同一origin配置では `xserver/deploy/.htaccess` を公開 `api/` へ使います。

PWAルートの `public/.htaccess` は検索拒否、CSP、クリックジャッキング防止、HTTPS固定などの公開面ヘッダーを設定します。`robots.txt` とHTMLのrobotsメタも併用します。XServerへPWAを配置した後は `.htaccess` を含めて転送し、`curl -I https://vault.example.com/` で実際のレスポンスヘッダーを確認してください。HSTSは `vault.example.com` だけに適用し、同じ親ドメイン上の他サイトへ波及する `includeSubDomains` は指定しません。

## 1. XServer側の準備

1. `vault.example.com` を追加し、無料独自SSLを有効化します。
2. サーバーパネルでPHP 8.3（または利用可能なサポート中PHP 8系）を選びます。
3. MariaDBデータベースと、このDBだけに権限を持つ専用のDBユーザーを作ります。
4. SSHを公開鍵認証で有効化します。
5. 上記の同一origin配置で、APIランタイムと公開wrapperを分けて転送します。

## 2. 設定

`config.example.php` を公開ディレクトリ外の `config.local.php` としてコピーし、XServerのサーバーパネルに表示されるMySQLホスト名、DB名、ユーザー名、パスワードを設定します。

```php
<?php
return [
    'dsn' => 'mysql:host=localhost;dbname=account_keyvault;charset=utf8mb4',
    'database_user' => 'account_vaultuser',
    'database_password' => '長いMySQLユーザーパスワード',
    'allowed_origins' => ['https://vault.example.com'],
    'revision_retention' => 50,
    'max_envelope_bytes' => 10 * 1024 * 1024,
    'trusted_proxy_addresses' => [],
    'base_path' => '/api',
];
```

`base_path='/api'` は、このアプリケーションが `/api` 外のリクエストを処理しないための境界です。置き場所を変える設定ではありません。公開APIルートは `/api/v1` に固定されているので、APIはドメインかサブドメインの直下の `/api` に置いてください。環境変数を利用できる構成では、`KV_DB_DSN`、`KV_DB_USER`、`KV_DB_PASSWORD`、`KV_ALLOWED_ORIGINS`、`KV_REVISION_RETENTION`、`KV_MAX_ENVELOPE_BYTES`、`KV_TRUSTED_PROXY_ADDRESSES`、`KV_BASE_PATH` がファイル設定より優先されます。

認証の失敗回数は、既定では PHP に接続した相手の IP アドレスごとに数えます。直前のプロキシが `X-Forwarded-For` の末尾に接続元を追加する構成では、そのプロキシの IP アドレスを `trusted_proxy_addresses` に登録します。環境変数ではカンマ区切りで指定できます。空欄や、登録したプロキシ以外からの接続では接続元を使います。従来の `trust_proxy` を有効にしている環境は、更新前に直前のプロキシと転送ヘッダーの付け方を確認し、そのアドレスを新しい設定欄に登録してください。

Apache/PHP側の `post_max_size` は `max_envelope_bytes * 3 + 262144` より大きくしてください。既定の10 MiB Envelope上限では `32M` 以上が必要です。追加端末pairing transferは共有/個人Spaceの暗号Envelopeをまとめて運ぶため、Envelope単体より大きくなります。API自身もContent-Lengthと実読込サイズ、さらにEnvelope単体サイズを検査します。

## 3. 単独Ownerの一回限りbootstrap

PWAの初期設定で次の形式のbootstrap JSONを保存します。

```json
{
  "format": "key-vault-xserver-bootstrap",
  "version": 1,
  "syncBaseUrl": "https://vault.example.com/api",
  "bootstrap": {
    "organizationId": "UUID v4",
    "organizationName": "会社名",
    "ownerUserId": "UUID v4",
    "ownerEmail": "owner@example.jp",
    "ownerDisplayName": "Owner表示名",
    "ownerDeviceId": "UUID v4",
    "ownerDeviceName": "初期端末名",
    "ownerDeviceToken": "32-byte Base64URL",
    "encryptedManagementKey": {}
  },
  "serverEnvironment": {
    "KV_BOOTSTRAP_ORGANIZATION_ID": "...",
    "KV_BOOTSTRAP_OWNER_TOKEN": "...",
    "KV_ALLOWED_ORIGINS": "https://vault.example.com"
  }
}
```

bootstrap JSONは暗号化済みOMKを含みますが、Owner device tokenも含むため公開ディレクトリには置きません。SSHで次を実行します。

```sh
cd /home/account/key-vault-server
php bin/install.php /home/account/key-vault-server/bootstrap.json
```

CLIのPHP実行名は契約サーバー上で `php -v` により確認してください。インストーラーは次を実施します。

- `schema.sql` の冪等適用
- MySQL named lockとtransactionの取得
- 組織が0件であることの再確認
- Owner、初期端末、暗号化済み管理鍵の登録
- Owner tokenのSHA-256バイナリハッシュだけを保存

組織が既に1件でも存在すれば処理を拒否します。共同OwnerやOwner追加を行う経路はありません。初回設定ファイルで接続し、確かめ済みの端末署名鍵で初回同期が済むと、接続情報が自動で入れ替わります。完了の表示が出た後はサーバー上のbootstrap JSONとPWAから出力した原本に含まれる接続情報を使えなくなるため、これらのファイルは必要に応じて削除できます。

## 4. 既存本番DBへのrelease配備

### 初回Owner端末の署名鍵を確認する

新設では、解錠したOwner端末が作った初回設定ファイルの署名公開鍵を、組織・Owner・端末と同じ取引で記録します。

既設では、新版への移行後にOwner端末の「設定済みに接続」で署名鍵の指紋を表示します。設置担当は端末の画面と別経路で指紋を照合し、PHPのシェルから一度だけ登録します。

金庫鍵の更新を受け取る既存端末では、クラウド同期設定の「設定済みに接続」でOwnerの公開鍵の照合用ファイルを選び、Ownerから別経路で受け取った指紋を入力して「指紋を照合して端末に保存」を押します。

```sh
php bin/install.php bind-owner-signing-key --fingerprint=<照合済みの指紋>
```

Fastifyの既設では、同じ画面から保存した公開鍵の照合用ファイルも渡します。コマンドは既設のSQLiteを設定した環境で実行します。

```sh
node dist/index.js bind-owner-signing-key --fingerprint=<照合済みの指紋> --candidate=<公開鍵の照合用ファイル>
```

いずれも、有効なOwner端末に一致する鍵を組織につき一度だけ結びます。本番での実行は設置担当が行います。

既存DBを更新する場合は、稼働中のApplicationへ新しい`src/`を上書きしてからmigrationを実行してはいけません。新コードが追加列を先に参照すると、`/health`は成功しても認証APIだけが500になります。順序は必ず「DBバックアップ → release staging → PHP lint/static contract → migration → schema検査 → API wrapper atomic切替 → PWA静的配備 → read-only preflight」です。

### 配備で確かめること

DBバックアップを取得した後、stage上のbundle hash、PHP lint／static contract、冪等migration、`check-schema.php`を確認し、API wrapperをrelease directoryへatomicに切り替えます。PWAはassets-first、`index.html`、`sw.js`の順で反映し、公開directory／fileを755／644へ確定します。

親PWAのCSPがAPIへ継承されないように、`xserver/deploy/.htaccess`はAPI応答を `Content-Security-Policy: default-src 'none'` へ明示上書きします。配備後の秘密なしpreflightでは `pwa-index`、`health`、`schema-readiness`、`meta-and-cors`、`unauthenticated-boundary` の5つが`ready`になることを確認します。

### 4.1 ローカルで秘密なしbundleを作る

先にrootのtest/buildを成功させ、内容hash付きbundleを作ります。bundleは許可リスト方式で、`config.local.php`、bootstrap JSON、`.kvkey`、`.env`、既存DBを含みません。

```powershell
npm test
npm run build
node --test scripts/production/preflight.node-test.mjs scripts/production/prepare-xserver-release.node-test.mjs
npm run prepare:xserver-release -- --release-id key-vault-YYYYMMDD-HHMM
```

出力先は`artifacts/production/<release-id>/`です。

```text
api-runtime.tar.gz
pwa-static.tar.gz
release-manifest.json
SHA256SUMS
```

checksumは転送破損を検出しますが、署名ではありません。4ファイルを同じSSH経路で転送し、サーバー側で`sha256sum -c SHA256SUMS`を実行します。

### 4.2 DBバックアップを先に確定する

初回移行前の本番配置では`/home/account/key-vault-server`が実directoryで、`config.local.php`はmode 600でした。現在はrelease directoryとmode 600のshared設定を使用します。以下の`<SSH接続先>`は、自分のサーバーの接続先に読み替えてください。作業時はバックアップ先と対象DBを画面表示し、`mysqldump`の`-p`プロンプトへDBパスワードを直接入力します。パスワードをコマンド履歴やチャットへ書きません。

```sh
umask 077
BACKUP_DIR=/home/account/key-vault-backups
install -d -m 700 "$BACKUP_DIR"
read -r -p 'DB name: ' DB_NAME
read -r -p 'DB user: ' DB_USER
BACKUP_FILE="$BACKUP_DIR/key-vault-$(date -u +%Y%m%dT%H%M%SZ).sql.gz"
printf 'backup target: host=localhost db=%s file=%s\n' "$DB_NAME" "$BACKUP_FILE"
read -r -p 'Type BACKUP to continue: ' CONFIRM
test "$CONFIRM" = BACKUP
set -o pipefail
mysqldump --single-transaction --quick --skip-lock-tables --hex-blob --default-character-set=utf8mb4 -h localhost -u "$DB_USER" -p "$DB_NAME" | gzip -9 > "$BACKUP_FILE"
test -s "$BACKUP_FILE"
gzip -t "$BACKUP_FILE"
sha256sum "$BACKUP_FILE" > "$BACKUP_FILE.sha256"
```

終了コード、`test -s`、`gzip -t`、`.sha256`の4点を確認できなければstageへ進みません。XServerパネルで取得したDBバックアップを使う場合も、取得日時・対象DB・復元方法を確認してから進みます。

対話入力を使えない管理作業では、リポジトリの`scripts/production/xserver-db-backup.php`をDocumentRoot外へ転送して実行できます。この補助スクリプトはprivate設定からDB資格情報を読み、mode 600の一時MySQL option fileだけを使って`mysqldump`を実行します。パスワードを引数、標準出力、履歴へ出さず、一時option fileは成功・失敗のどちらでも削除します。

```sh
php /private/incoming/xserver-db-backup.php \
  /home/account/key-vault-server/config.local.php \
  /home/account/key-vault-backups
```

### 4.3 bundleをstageし、現行設定を共有設定へ安全に複製する

ローカルPowerShellから、秘密を含まない4ファイルだけをincoming directoryへ転送します。

```powershell
$releaseId = 'key-vault-YYYYMMDD-HHMM'
ssh "<SSH接続先>" "install -d -m 700 /home/account/key-vault-incoming/$releaseId"
scp "artifacts/production/$releaseId/api-runtime.tar.gz" "artifacts/production/$releaseId/pwa-static.tar.gz" "artifacts/production/$releaseId/release-manifest.json" "artifacts/production/$releaseId/SHA256SUMS" "<SSH接続先>:/home/account/key-vault-incoming/$releaseId/"
```

SSH側でrelease IDをもう一度指定し、既存directoryへの上書きを拒否します。

```sh
RELEASE_ID=key-vault-YYYYMMDD-HHMM
INCOMING="/home/account/key-vault-incoming/$RELEASE_ID"
RELEASE_DIR="/home/account/key-vault-releases/$RELEASE_ID"
PWA_STAGE="/home/account/key-vault-pwa-releases/$RELEASE_ID"
cd "$INCOMING"
sha256sum -c SHA256SUMS
test ! -e "$RELEASE_DIR"
test ! -e "$PWA_STAGE"
install -d -m 700 "$RELEASE_DIR" "$PWA_STAGE" /home/account/key-vault-shared
tar -xzf api-runtime.tar.gz -C "$RELEASE_DIR"
tar -xzf pwa-static.tar.gz -C "$PWA_STAGE"
php "$RELEASE_DIR/bin/verify-release.php" "$INCOMING/release-manifest.json" api-runtime "$RELEASE_DIR"
php "$RELEASE_DIR/bin/verify-release.php" "$INCOMING/release-manifest.json" pwa-static "$PWA_STAGE"
test -f /home/account/key-vault-server/config.local.php
test ! -e /home/account/key-vault-shared/config.local.php
install -m 600 /home/account/key-vault-server/config.local.php /home/account/key-vault-shared/config.local.php
ln -s /home/account/key-vault-shared/config.local.php "$RELEASE_DIR/config.local.php"
```

共有設定への複製はbundleへ秘密を入れる処理ではありません。現行Applicationは旧directoryの設定を使い続け、新releaseだけがsymlink経由で共有設定を読みます。

### 4.4 PHP lint、static contract、migration、schema検査

中身を見せずに使わせる共有の目録を暗号化する版へ切り替える前に、次の照会が 0 件であることを確認します。残っている場合は、旧版の同期 API を使い、Owner の通常の解錠で暗号化を終えてから切り替えます。対応版は旧形式の目録を表示せず、入力にも使いません。

```sql
SELECT COUNT(*)
FROM use_only_catalog_entries AS catalog
JOIN use_only_shares AS share ON share.share_id = catalog.share_id
WHERE share.revoked_at IS NULL AND catalog.usable = 1 AND catalog.schema_version <> 2;
```

この版の移行は旧3列に空の既定値を付けます。列の撤去は、対応版への切り替えと暗号化目録の復元確認を終えた後に行います。

CLIの既定の`php`がPHP 8.1より古いと、`array_is_list()`が無いため設定の読込み（`Config::load()`）で落ちます。署名検証の`sodium`拡張が無いこともあります。Web実行と同じ版を名指しします。

```sh
PHP=/opt/php-<版>/bin/php
"$PHP" -v
"$PHP" -m | grep -x sodium
find "$RELEASE_DIR/src" "$RELEASE_DIR/public" "$RELEASE_DIR/bin" "$RELEASE_DIR/tests" -type f -name '*.php' -exec "$PHP" -l {} \;
KV_CONFIG_FILE=/home/account/key-vault-shared/config.local.php "$PHP" "$RELEASE_DIR/tests/static_contract.php"
```

CLIがWebと同じ版（PHP 8.1以上・sodiumあり）で、全ファイルとstatic contractが終了コード0になった後だけDB更新へ進みます。対象とbackupを再表示し、release IDの入力を要求します。

```sh
printf 'migration target: release=%s config=%s backup=%s\n' "$RELEASE_ID" /home/account/key-vault-shared/config.local.php "$BACKUP_FILE"
read -r -p "Type MIGRATE $RELEASE_ID to continue: " CONFIRM
test "$CONFIRM" = "MIGRATE $RELEASE_ID"
KV_CONFIG_FILE=/home/account/key-vault-shared/config.local.php "$PHP" "$RELEASE_DIR/bin/migrate.php"
KV_CONFIG_FILE=/home/account/key-vault-shared/config.local.php "$PHP" "$RELEASE_DIR/bin/check-schema.php"
```

### 4.5 API wrapperをatomicに切り替える

migrationとschema検査が成功した後だけ、DocumentRoot内の薄いwrapperを同一filesystem上の`mv`で差し替えます。先に旧wrapperをincomingへ保存します。

```sh
DOCROOT=/home/account/example.com/public_html/vault.example.com
API_WRAPPER="$DOCROOT/api/index.php"
cp -p "$API_WRAPPER" "$INCOMING/api-index.before.php"
cp -p "$DOCROOT/api/.htaccess" "$INCOMING/api-htaccess.before"
sha256sum "$INCOMING/api-index.before.php" > "$INCOMING/api-index.before.php.sha256"
cp -p "$RELEASE_DIR/deploy/.htaccess" "$DOCROOT/api/..htaccess.$RELEASE_ID.tmp"
chmod 644 "$DOCROOT/api/..htaccess.$RELEASE_ID.tmp"
mv -f "$DOCROOT/api/..htaccess.$RELEASE_ID.tmp" "$DOCROOT/api/.htaccess"
WRAPPER_TMP="$DOCROOT/api/.index.php.$RELEASE_ID.tmp"
sed "s#^require .*#require '$RELEASE_DIR/public/index.php';#" "$RELEASE_DIR/deploy/api-index.php.example" > "$WRAPPER_TMP"
chmod 644 "$WRAPPER_TMP"
"$PHP" -l "$WRAPPER_TMP"
grep -F "require '$RELEASE_DIR/public/index.php';" "$WRAPPER_TMP"
mv -f "$WRAPPER_TMP" "$API_WRAPPER"
```

`mv`前にlintまたはrequire先確認が失敗した場合は現行wrapperを触りません。切替後のhealth/readinessに失敗した場合は、保存済み旧wrapperを一時ファイルへコピーしてから同じ`mv`方式で戻します。追加DDLは旧Applicationと後方互換であるため、コードrollback時にDBを即時restoreしません。

### 4.6 PWAをassets-first、index、Service Workerの順で配備する

PWA全体をDocumentRootへ一括上書きしません。新しいcontent-hash assetとworkbox、ルートの固定名ファイルを先に置き、`index.html`、最後に`sw.js`を同一filesystem上で差し替えます。旧hash assetはpreflight成功まで削除しません。梱包にルートファイルを追加するときは、以下の配備と権限設定の対象にも含めます。

```sh
PWA_BEFORE="$INCOMING/pwa-before"
PWA_SUPPORT_FILES='.htaccess apple-touch-icon.png favicon.svg manifest.webmanifest robots.txt vault-icon.svg'
install -d -m 700 "$PWA_BEFORE" "$DOCROOT/assets"
for NAME in $PWA_SUPPORT_FILES index.html sw.js; do
  if [ -f "$DOCROOT/$NAME" ]; then
    cp -p "$DOCROOT/$NAME" "$PWA_BEFORE/"
  fi
done
cp -p "$PWA_STAGE/assets/"* "$DOCROOT/assets/"
cp -p "$PWA_STAGE/"workbox-*.js "$DOCROOT/"
for NAME in $PWA_SUPPORT_FILES; do
  cp -p "$PWA_STAGE/$NAME" "$DOCROOT/.$NAME.$RELEASE_ID.tmp"
  mv -f "$DOCROOT/.$NAME.$RELEASE_ID.tmp" "$DOCROOT/$NAME"
done
cp -p "$PWA_STAGE/index.html" "$DOCROOT/.index.html.$RELEASE_ID.tmp"
mv -f "$DOCROOT/.index.html.$RELEASE_ID.tmp" "$DOCROOT/index.html"
cp -p "$PWA_STAGE/sw.js" "$DOCROOT/.sw.js.$RELEASE_ID.tmp"
mv -f "$DOCROOT/.sw.js.$RELEASE_ID.tmp" "$DOCROOT/sw.js"

# stagingはumask 077で作るため、公開対象だけを明示的に公開読取へ戻す。
# .user.ini、api/、共有設定、release/incomingの権限はここで変更しない。
chmod 755 "$DOCROOT" "$DOCROOT/assets"
find "$DOCROOT/assets" -maxdepth 1 -type f -exec chmod 644 {} \;
for NAME in $PWA_SUPPORT_FILES index.html sw.js; do
  chmod 644 "$DOCROOT/$NAME"
done
find "$DOCROOT" -maxdepth 1 -type f -name 'workbox-*.js' -exec chmod 644 {} \;
```

### 4.7 read-only preflightを配備完了条件にする

ローカル端末から秘密なしpreflightを実行します。

```powershell
npm run preflight:production -- --base-url https://vault.example.com
```

`pwa-index`、`health`、`schema-readiness`、`meta-and-cors`、`unauthenticated-boundary`が全て成功した場合だけ配備完了です。失敗時はスタッフ招待を作成せず、API wrapper/PWA top-levelを保存済みファイルから戻して原因を調査します。Owner移譲や招待作成をこの配備手順へ含めません。

`migrate.php`の変更は既存Applicationと互換な追加DDLです。既存のOrganization/User/Space/Envelopeを削除・初期化せず、`device_pairings`、`staff_provisionings`、`owner_transfers`、`user_revocation_state`、`device_signing_keys`、`signing_key_revocations`、`devices.client_type`、`devices.scope` の追加、およびpairing暗号文列の容量更新だけを冪等に行います。既存deviceには`full` scope、既存userにはrevision 0の失効stateとfull-row SHA-256が設定されます。`check-schema.php`は必要なtable/column/indexと`encrypted_transfer_json`の型をread-onlyで確認し、資格情報やデータ内容を出力しません。

## 5. 動作確認

```sh
curl --fail --silent --show-error https://vault.example.com/api/v1/health
curl --fail --silent --show-error https://vault.example.com/api/v1/meta
```

`/health`はDB接続の`SELECT 1`だけを確認するため、migration完了判定には使用しません。上記`check-schema.php`の成功に加え、切替後はOwner端末tokenを画面や履歴へ残さない方法で、認証付き`GET /api/v1/devices`と`HEAD /api/v1/spaces/{spaceId}`も確認してください。

期待する主要レスポンス:

```json
{"status":"ok"}
```

```json
{"product":"key-vault-sync","apiVersion":1,"compatibleClientVersions":[1],"maxEnvelopeBytes":10485760}
```

PHP実行環境がある開発機では、構文検査と依存DB不要の契約検査を実行できます。

```sh
find src public bin tests -name '*.php' -print0 | xargs -0 -n1 php -l
php tests/static_contract.php
```

完全なAPI検証には、空のMariaDBテストDBへbootstrapして、招待claim、個人Space ACL、共有Space、HEAD/GET、同一revisionへの並行PUT、revision保持数を確認してください。開発機での試験とは別に、実際に使うサーバーのPHPとMariaDBでも最終確認が必要です。

## APIとセキュリティ境界

実装するルート:

- `GET /api/v1/health`, `GET /api/v1/meta`
- `POST /api/v1/invitations/{code}/claim`
- `POST /api/v1/devices/pair`
- `POST /api/v1/devices/pair/{pairingId}/join`
- `GET/DELETE /api/v1/devices/pair/{pairingId}`
- `POST /api/v1/devices/pair/{pairingId}/approve|complete|ack`
- `GET /api/v1/devices`（full-scope端末だけ。既存端末一覧とserver-owned `revocation_snapshot`を同一transaction snapshotで返す）
- `POST /api/v1/devices/recover-current`（全full端末が失効した場合だけ、保存済みの失効端末tokenで同じ端末を復旧）
- `DELETE /api/v1/devices/{deviceId}`（query無しは従来どおり端末失効。`signing_key_id`と`minimum_epoch`を両方指定する場合だけ署名鍵失効。後者は`If-Match`にsnapshot revisionが必須）
- `PUT /api/v1/devices/{deviceId}/signing-key`（current full-scope端末だけ。`If-Match` revision CASでEd25519公開鍵を登録・rotation）
- `GET /api/v1/devices/signing-state`（current device、active signing key、失効集合、minimum unlock epoch、snapshot SHA-256を同一transactionで返す）
- `GET/POST /api/v1/staff-provisioning/{invitationId}[ /wrapped ]`
- `GET/POST /api/v1/spaces`
- `HEAD/GET/PUT /api/v1/spaces/{spaceId}`
- `GET /api/v1/spaces/{spaceId}/revisions?after=N`
- `GET /api/v1/owner/users`
- `GET/POST /api/v1/owner/mirror-devices`
- `POST /api/v1/owner/invitations`
- `GET/POST /api/v1/owner/staff-provisioning/{invitationId}[ /provision | /finalize ]`
- `GET /api/v1/owner/users/{userId}/personal-space`
- `POST /api/v1/owner/users/{userId}/suspend`
- `POST /api/v1/owner/users/{userId}/reactivate`、`GET /api/v1/owner/users/{userId}/status-events`
- `POST /api/v1/owner/transfer`, `GET/POST /api/v1/owner/transfer/{transferId}[ /provision | /finalize ]`
- `GET/POST /api/v1/owner-transfer/{transferId}[ /join | /wrapped ]`

追加端末pairingでは15分・一回限りのcodeとP-256 ECDH公開鍵を使います。既存端末が生成した新device token、対象ユーザーの共有/個人Space暗号Envelope、Ownerの場合だけUser KEKで包んだ管理鍵を、新端末公開鍵向けにAES-256-GCM暗号化します。サーバーにはtokenのSHA-256 hashと暗号化transferだけを保存し、新端末がtransferを復号してackするまで`devices`へ追加しません。Space DEK、User KEK、平文OMK、金庫パスフレーズ、`.kvkey` はtransferにもAPIにも含めません。

暗号文の写しを取る機械（mirror）にはOwner端末tokenを常駐させません。Ownerのfull-scope端末から `POST /api/v1/owner/mirror-devices` で `kvmr_` tokenを発行し、平文tokenはこの一度だけ受け取ります。`mirror-read` deviceはOwnerが見えるSpaceのlist/GET/HEADだけを許可され、revision一覧、PUT、POST、DELETE、Owner APIは403になります。失効は既存の `DELETE /api/v1/devices/{deviceId}` をOwner端末から実行します。

schema version 3の`signer-revocation-snapshot-v1`は、`revision`、`generated_at`、`revoked_device_ids`、`revoked_signing_key_ids`、`minimum_epoch`の5欄だけを返します。端末失効、署名鍵失効、スタッフ停止、Owner移譲による一括失効は対象userのrevisionを同じtransactionで一度だけ進めます。同じ端末または署名鍵を同じepoch条件で再失効するretryはwrite 0、revision不変です。署名鍵失効は`signing_key_id`が`^[a-z0-9-]{1,64}$`、`minimum_epoch`が0以上の安全整数であることを要求し、stale `If-Match`は409で拒否します。mirror-readの403境界は変えません。

全full端末を失効して通常認証が401になった場合、解錠済み金庫に保存されていた同じfull端末tokenを`recover-current`へ一度だけ送り、その端末を復旧して同期を再試行します。別のactive full端末がある場合、未登録token、mirror token、停止利用者は復旧しません。パスフレーズ、`.kvkey`、DEK、金庫暗号文を復旧APIへ送りません。復旧でもrevocation revisionを同じtransaction内で1進めます。

`signer-registration-state-v1`は秘密鍵を受け取りません。登録bodyは厳格6欄で、公開鍵はEd25519 raw 32 byteのBase64URL、初回`key_generation=1`、rotationは1ずつ増加、`minimum_unlock_epoch`は非減少です。登録・rotation・旧鍵失効・revision更新は同じtransactionで確定し、同じ`operation_id`と完全同値のretryだけwrite 0で返します。authority 3表のfull-row SHA-256、identity、CASが一致しない場合はfail-closedします。

既存DBでは`install.php`や`schema.sql`を再実行せず、「新releaseをstaging配置 → 新releaseの`migrate.php` → `check-schema.php` → 成功後にApplication切替」の順序を守ってください。live Applicationの上書き後にmigrationする手順は禁止です。

スタッフ初回導入は24時間、Owner移譲は15分の有効期限でP-256 ECDH/HKDF/AES-GCM中継を使用します。PHP/MySQL側が保持するのは公開鍵、暗号bundle、暗号ラップ、token/code hash、状態だけです。Owner移譲の最終transactionは旧Ownerをmemberへ変更し、新Ownerを唯一のOwnerへ昇格し、暗号化OMKラップを差し替え、旧Ownerのfull/mirror-read資格を全失効します。平文OMK、User KEK、DEKは受け取りません。

防御境界:

- 全SQLはPDO native prepared statementsを使用
- Device tokenと招待コードはSHA-256ハッシュのみ保存し、照合時に `hash_equals`
- 単独Ownerのfull-scope端末だけがmirror deviceを発行・一覧・失効でき、mirror tokenはSpace list/GET/HEAD以外を中央認可で拒否
- pairing code、device token hash、状態遷移をtransactionと条件付きUPDATEで一回限りにする
- Originの完全一致allowlist
- Bearer認証失敗を送信元IPのSHA-256単位で1分20回に制限
- personal Spaceを本人と単独Owner以外へ一覧・メタデータを含めて返さない
- PUTは`If-Match`必須、transaction内の`SELECT ... FOR UPDATE`とrevision条件付きUPDATEでCAS
- 現行および保持対象revisionのEnvelope JSONをSHA-256で破損検査
- エラーにはSQL、スタック、token、リクエスト本文、Envelopeを含めない
- CORSは認証そのものではないため、すべての保護ルートでBearer tokenとACLを検証

サーバーが保存するのは暗号Envelopeと同期メタデータです。暗号方式の真正性はクライアント側AES-GCMが担い、サーバー側Envelope hashは保存破損の早期検出用です。
