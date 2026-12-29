[CmdletBinding(SupportsShouldProcess)] param()
. (Join-Path $PSScriptRoot 'Common.ps1')
$expected = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'Ryuko\KeyVault'))
if ([IO.Path]::GetFullPath($script:KeyVaultInstallRoot) -ne $expected) { throw 'Refusing to remove an unexpected install path.' }
Write-Warning 'アンインストールすると、このWindowsユーザー用のbroker tokenとローカル設定は復元できません。金庫本体は削除しません。'
if (-not $PSCmdlet.ShouldProcess($expected, 'Key Vault PC連携をアンインストール')) { return }
Stop-KeyVaultBroker
Remove-ItemProperty -Path $script:KeyVaultRunKey -Name $script:KeyVaultRunName -ErrorAction SilentlyContinue
Set-Location $env:TEMP
Remove-Item -LiteralPath $expected -Recurse -Force
Write-Host 'Key Vault PC連携を削除しました。Edgeの拡張機能画面からunpacked拡張も削除してください。'
