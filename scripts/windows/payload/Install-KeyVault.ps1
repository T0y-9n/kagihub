[CmdletBinding()] param(
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPackageId,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedZipSha256,
  [Parameter(Mandatory)][string]$SourceZipPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')

$mutex = New-Object Threading.Mutex($false, 'Local\Ryuko.KeyVault.Install.v1'); $locked = $false; $rootStage = $null; $rootBackup = $null; $temporaryRelease = $null
try {
  # An earlier install that died while it held the lock leaves it to this one.
  try { $locked = $mutex.WaitOne([TimeSpan]::FromSeconds(30)) }
  catch [Threading.AbandonedMutexException] { $locked = $true }
  if (-not $locked) { throw '別のKey Vault install/updateが実行中です。' }
  & (Join-Path $PSScriptRoot 'Preflight-KeyVaultPackage.ps1') -Quiet -ExpectedPackageId $ExpectedPackageId -ExpectedZipSha256 $ExpectedZipSha256 -SourceZipPath $SourceZipPath
  $packageRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..')); $manifest = Test-KeyVaultPackageManifest -PackageRoot $packageRoot
  $releaseRoot = Join-Path $script:KeyVaultInstallRoot 'releases'; $releasePath = Join-Path $releaseRoot $manifest.packageId; $temporaryRelease = "$releasePath.new"
  $previousActive = if (Test-Path -LiteralPath $script:KeyVaultActiveFile) { Get-Content -LiteralPath $script:KeyVaultActiveFile -Raw } else { $null }
  $runItem = Get-ItemProperty -Path $script:KeyVaultRunKey -Name $script:KeyVaultRunName -ErrorAction SilentlyContinue
  $previousRun = if ($runItem) { $runItem.$($script:KeyVaultRunName) } else { $null }
  $transactionId = [Guid]::NewGuid().ToString('N'); $rootStage = Join-Path $script:KeyVaultStateRoot "root-stage-$transactionId"; $rootBackup = Join-Path $script:KeyVaultStateRoot "root-backup-$transactionId"
  $rootFiles = @('Common.ps1','Start-KeyVaultBroker.ps1','Start-KeyVaultMcp.mjs','Health-KeyVault.ps1','Copy-KeyVaultBrokerToken.ps1','Uninstall-KeyVault.ps1','mcp-node.exe'); $rootHadFile = @{}
  New-Item -ItemType Directory -Force -Path $releaseRoot, $script:KeyVaultStateRoot, $rootStage, $rootBackup | Out-Null; Protect-KeyVaultStateAcl
  if (Test-Path -LiteralPath $releasePath -PathType Container) {
    $existing = Test-KeyVaultPackageManifest -PackageRoot $releasePath; if ($existing.packageId -ne $manifest.packageId) { throw '既存releaseのidentityが一致しません。' }
  } else {
    if (Test-Path -LiteralPath $temporaryRelease) { Remove-Item -LiteralPath $temporaryRelease -Recurse -Force }
    New-Item -ItemType Directory -Path $temporaryRelease | Out-Null
    foreach ($name in @('broker','extension','runtime','windows','package-manifest.json')) { Copy-Item -LiteralPath (Join-Path $packageRoot $name) -Destination $temporaryRelease -Recurse }
    $placed = Test-KeyVaultPackageManifest -PackageRoot $temporaryRelease; if ($placed.packageId -ne $manifest.packageId) { throw '配置後releaseのidentityが一致しません。' }
    Move-Item -LiteralPath $temporaryRelease -Destination $releasePath; [void](Test-KeyVaultPackageManifest -PackageRoot $releasePath)
  }
  foreach ($name in $rootFiles) {
    $source = if ($name -eq 'mcp-node.exe') { Join-Path $releasePath 'runtime\node.exe' } else { Join-Path $releasePath "windows\$name" }
    Copy-Item -LiteralPath $source -Destination (Join-Path $rootStage $name)
    $destination = Join-Path $script:KeyVaultInstallRoot $name; $rootHadFile[$name] = Test-Path -LiteralPath $destination -PathType Leaf
    if ($rootHadFile[$name]) { Copy-Item -LiteralPath $destination -Destination (Join-Path $rootBackup $name) }
  }
  try {
    Remove-ItemProperty -Path $script:KeyVaultRunKey -Name $script:KeyVaultRunName -ErrorAction SilentlyContinue; Stop-KeyVaultBroker
    if (-not $previousActive) { Initialize-KeyVaultBrokerToken -AllowCreate }
    $activeTemporary = "$script:KeyVaultActiveFile.new"; [IO.File]::WriteAllText($activeTemporary, (@{ packageId=$manifest.packageId; releasePath=$releasePath } | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false)); Move-Item -LiteralPath $activeTemporary -Destination $script:KeyVaultActiveFile -Force
    & (Join-Path $releasePath 'windows\Start-KeyVaultBroker.ps1')
    if (-not (Test-KeyVaultHealth -Quiet -ExpectedPackageId $manifest.packageId -ExpectedReleasePath $releasePath)) { throw 'New release identity failed health verification.' }
    foreach ($name in $rootFiles) { Move-Item -LiteralPath (Join-Path $rootStage $name) -Destination (Join-Path $script:KeyVaultInstallRoot $name) -Force }
    New-Item -ItemType Directory -Force -Path $script:KeyVaultRunKey | Out-Null
    # The short switches make room for the full path: Windows documents 260 characters for a Run value.
    # They stand for -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass, and -ShowRecovery of the script.
    $launcher = "`"$([Environment]::SystemDirectory)\WindowsPowerShell\v1.0\powershell.exe`" -NoP -NonI -W Hidden -Ex Bypass -File `"$(Join-Path $releasePath 'windows\Start-KeyVaultBroker.ps1')`" -Show"; Set-ItemProperty -Path $script:KeyVaultRunKey -Name $script:KeyVaultRunName -Value $launcher
    if (-not (Test-KeyVaultHealth -Quiet -ExpectedPackageId $manifest.packageId -ExpectedReleasePath $releasePath)) { throw 'Final active release health verification failed.' }
  } catch {
    try { Stop-KeyVaultBroker } catch { }
    if ($previousActive) { [IO.File]::WriteAllText($script:KeyVaultActiveFile, $previousActive, [Text.UTF8Encoding]::new($false)) } else { Remove-Item -LiteralPath $script:KeyVaultActiveFile -Force -ErrorAction SilentlyContinue }
    foreach ($name in $rootFiles) { $destination = Join-Path $script:KeyVaultInstallRoot $name; if ($rootHadFile[$name]) { Copy-Item -LiteralPath (Join-Path $rootBackup $name) -Destination $destination -Force } else { Remove-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue } }
    if ($previousRun) { New-Item -ItemType Directory -Force -Path $script:KeyVaultRunKey | Out-Null; Set-ItemProperty -Path $script:KeyVaultRunKey -Name $script:KeyVaultRunName -Value $previousRun } else { Remove-ItemProperty -Path $script:KeyVaultRunKey -Name $script:KeyVaultRunName -ErrorAction SilentlyContinue }
    if ($previousActive) {
      try { & (Join-Path (Get-KeyVaultActiveRelease) 'windows\Start-KeyVaultBroker.ps1') }
      catch { Write-Warning '前の仲介を再開できませんでした。保護済みの値は維持しています。現在の配布版を再導入して復旧してください。' }
    }
    throw
  }
  Write-Host 'Key Vault PC連携をこのWindowsユーザーへインストールしました。' -ForegroundColor Green
  Write-Host "1. Edgeで既存unpacked拡張を削除し、次を改めて読み込みます: $(Join-Path $releasePath 'extension')"
  Write-Host "2. 拡張IDが $script:KeyVaultExtensionId、versionとpathが今回releaseであることを確認します。"
  Write-Host '3. 接続tokenは拡張storage.localではOS暗号化を保証しません。社内パイロットの残存リスクです。'
} finally {
  foreach ($path in @($rootStage,$rootBackup,$temporaryRelease)) { if ($path -and (Test-Path -LiteralPath $path)) { Remove-Item -LiteralPath $path -Recurse -Force } }
  if ($locked) { $mutex.ReleaseMutex() }; $mutex.Dispose()
}
