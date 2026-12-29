# Key Vault 社内PC導入（Windows・パイロット）

これは署名済みCRXやEdge Store版ではなく、固定IDのunpacked拡張を使う社内パイロット用パッケージです。Edgeの開発者モード警告は消せません。恒久的な全社配布には、Edge Store公開または管理者が明示的に構成するEnterprise Policyが別途必要です。このinstallerは管理者権限やEdge Policyを変更しません。

## 導入

1. OwnerからZIPとは別の認証済み経路で、64桁のZIP SHA-256とpackageIdを受け取ります。同じ共有フォルダのchecksumだけでは真正性を確認できません。
2. 信頼済みの`Verify-KeyVaultZip.ps1`へZIP、expected SHA-256、expected packageId、空の展開先を渡します。一致するまで展開・実行しません。検証は同時実行を直列化し、固有の一時directoryで全fileを確認してから完成した展開先へ切り替えます。
3. 表示された`Install-KeyVault.ps1`コマンドを実行します。expected値と元ZIPはinstall時にも必須です。
4. Edgeで `edge://extensions` を開き、開発者モードをONにして、画面に表示された `extension` フォルダーを「展開して読み込み」で選びます。
5. 拡張の「接続設定」を開き、`%LOCALAPPDATA%\Ryuko\KeyVault\Copy-KeyVaultBrokerToken.ps1` を実行してtokenを貼り付けます。broker URLは `http://127.0.0.1:7341` のままです。
6. Key Vault PWAの「ブラウザ自動入力」で、画面に表示された拡張IDを登録します。

tokenはDPAPIで現在のWindowsユーザーに結び付けて保存され、コマンドライン、ログ、ZIP、共有フォルダへ出しません。broker通信ではraw tokenを送らず、一回限りchallengeのHMACでdaemon・request・responseを相互確認します。コピー用スクリプトは90秒後に同じクリップボード内容を消去します。ただし拡張の`storage.local`はOS暗号化を保証しないため、社内パイロットの残存リスクです。

## AIクライアント

MCPサーバーのcommandには `%LOCALAPPDATA%\Ryuko\KeyVault\mcp-node.exe`、引数には `%LOCALAPPDATA%\Ryuko\KeyVault\Start-KeyVaultMcp.mjs` を設定します。tokenをMCP設定や引数へ書きません。常駐daemonはWindowsユーザーのログオン時にHKCU Runから起動し、MCP proxyはAIクライアントから必要時だけ起動します。

## 確認・更新・削除

- 状態確認: `%LOCALAPPDATA%\Ryuko\KeyVault\Health-KeyVault.ps1`
- 更新: 新しいexpected値でZIPを再検証してinstallします。完了後、Edgeの旧unpacked拡張を削除し、新releaseの`extension`を再読込して固定ID・version・pathを確認します。保護ファイルの形式を初めて切り替えた回は、導入手順5の拡張専用トークンで接続を設定し直します。
- 更新に失敗した場合は有効な配布版の指定を旧版へ戻します。切り替え済みの保護ファイルを扱えない旧版が停止した場合は、現在の配布版を再導入します。保護ファイルが壊れている場合は、仲介を終了し、同じ Windows アカウントで作った最後の正常なバックアップを元の場所へ戻します。
- 削除: `%LOCALAPPDATA%\Ryuko\KeyVault\Uninstall-KeyVault.ps1` を実行します。broker tokenは復元不能になりますが、PWA金庫は削除しません。最後にEdgeからunpacked拡張を削除します。

拡張IDはmanifest内の公開鍵から `ldpehloghmdpjckjofcmliembdjnhmkb` に固定しています。これはID固定用の公開情報であり、署名を意味しません。将来CRX署名を行う場合の秘密鍵はこのリポジトリや配布ZIPへ入れず、別の秘密管理と署名手順が必要です。
