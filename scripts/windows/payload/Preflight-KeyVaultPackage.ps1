[CmdletBinding()] param(
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPackageId,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedZipSha256,
  [Parameter(Mandatory)][string]$SourceZipPath,
  [switch]$Quiet
)
. (Join-Path $PSScriptRoot 'Common.ps1')

$packageRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$manifest = Test-KeyVaultPackageManifest -PackageRoot $packageRoot
if ($manifest.packageId -ne $ExpectedPackageId) { throw '別経路で受け取ったexpected packageIdと一致しません。' }
$sourceZip = [IO.Path]::GetFullPath($SourceZipPath)
if (-not (Test-Path -LiteralPath $sourceZip -PathType Leaf) -or (Get-FileHash -LiteralPath $sourceZip -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ExpectedZipSha256) { throw '配布ZIPのSHA-256が別経路のexpected値と一致しません。' }
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [Runtime.InteropServices.Architecture]::X64) { throw 'Windows x64 PCが必要です。' }

$extensionManifestPath = Join-Path $packageRoot 'extension\manifest.json'
$extensionManifest = [IO.File]::ReadAllText($extensionManifestPath, [Text.UTF8Encoding]::new($false)) | ConvertFrom-Json
if (-not $extensionManifest.key) { throw '拡張の固定ID公開鍵がありません。' }
$publicKey = [Convert]::FromBase64String([string]$extensionManifest.key)
$sha = [Security.Cryptography.SHA256]::Create()
try { $digest = $sha.ComputeHash($publicKey) } finally { $sha.Dispose(); [Array]::Clear($publicKey, 0, $publicKey.Length) }
$alphabet = 'abcdefghijklmnop'
$extensionId = -join ($digest[0..15] | ForEach-Object { [string]$alphabet[($_ -shr 4)] + [string]$alphabet[($_ -band 15)] })
[Array]::Clear($digest, 0, $digest.Length)
if ($extensionId -ne $script:KeyVaultExtensionId -or $manifest.extensionId -ne $script:KeyVaultExtensionId) { throw '拡張IDが配布manifestと一致しません。' }

$node = Join-Path $packageRoot 'runtime\node.exe'
$nodeVersion = (& $node --version 2>$null).Trim()
if ($LASTEXITCODE -ne 0 -or $nodeVersion -ne 'v24.19.0') { throw '同梱Node runtimeのversionがsecurity floorと一致しません。' }

$client = [Net.Sockets.TcpClient]::new()
try { try { $client.Connect('127.0.0.1', 7341); $portInUse = $true } catch { $portInUse = $false } } finally { $client.Dispose() }
if ($portInUse -and (-not (Test-Path -LiteralPath $script:KeyVaultSecretFile) -or -not (Test-KeyVaultHealth -Quiet -AllowPreviousGeneration))) { throw '127.0.0.1:7341を別のprocessが使用しています。認証情報は送らず、導入を停止しました。' }
if (-not $Quiet) {
  Write-Host "外部expected値・内部パッケージ検証: 合格 ($($manifest.packageId.Substring(0, 12)))" -ForegroundColor Green
  Write-Host "固定拡張ID: $extensionId"; Write-Host "Node runtime: $nodeVersion"
  Write-Host '管理者権限・Edge Policy・証明書storeは変更しません。'
}
