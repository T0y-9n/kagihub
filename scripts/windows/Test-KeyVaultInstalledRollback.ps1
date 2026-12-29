[CmdletBinding()] param(
  [Parameter(Mandatory)][string]$PackageRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$installRoot = Join-Path $env:LOCALAPPDATA 'Ryuko\KeyVault'
$activePath = Join-Path $installRoot '.state\active.json'
$tokenPath = Join-Path $installRoot '.state\broker-token.dpapi'
$previousActive = Get-Content -LiteralPath $activePath -Raw | ConvertFrom-Json
$previousTokenHash = (Get-FileHash -LiteralPath $tokenPath -Algorithm SHA256).Hash
$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) "key-vault-rollback-$([Guid]::NewGuid().ToString('N'))"
$fixtureRoot = Join-Path $temporaryRoot 'KeyVault-PC'
$fixtureZip = Join-Path $temporaryRoot 'rollback-fixture.zip'

try {
  New-Item -ItemType Directory -Path $temporaryRoot | Out-Null
  Copy-Item -LiteralPath $PackageRoot -Destination $fixtureRoot -Recurse
  $failureScript = Join-Path $fixtureRoot 'windows\Start-KeyVaultBroker.ps1'
  [IO.File]::WriteAllText($failureScript, "throw 'INTENTIONAL_ROLLBACK_FIXTURE'`r`n", [Text.UTF8Encoding]::new($true))

  $manifestPath = Join-Path $fixtureRoot 'package-manifest.json'
  $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
  $file = $manifest.files | Where-Object path -eq 'windows/Start-KeyVaultBroker.ps1'
  $file.sha256 = (Get-FileHash -LiteralPath $failureScript -Algorithm SHA256).Hash.ToLowerInvariant()
  $file.size = (Get-Item -LiteralPath $failureScript).Length
  $identities = @($manifest.files | ForEach-Object { "$($_.path)`n$($_.sha256)`n$($_.size)" })
  [Array]::Sort($identities, [StringComparer]::Ordinal)
  $identityBytes = [Text.Encoding]::UTF8.GetBytes($identities -join "`n")
  $sha = [Security.Cryptography.SHA256]::Create()
  try { $manifest.packageId = ([BitConverter]::ToString($sha.ComputeHash($identityBytes))).Replace('-', '').ToLowerInvariant() }
  finally { $sha.Dispose(); [Array]::Clear($identityBytes, 0, $identityBytes.Length) }
  [IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
  Compress-Archive -LiteralPath $fixtureRoot -DestinationPath $fixtureZip -CompressionLevel Fastest
  $fixtureZipHash = (Get-FileHash -LiteralPath $fixtureZip -Algorithm SHA256).Hash.ToLowerInvariant()

  $failedAsPlanned = $false
  try {
    & (Join-Path $fixtureRoot 'windows\Install-KeyVault.ps1') `
      -ExpectedPackageId $manifest.packageId -ExpectedZipSha256 $fixtureZipHash -SourceZipPath $fixtureZip
  } catch {
    if ($_.Exception.Message -notmatch 'INTENTIONAL_ROLLBACK_FIXTURE') { throw }
    $failedAsPlanned = $true
  }
  if (-not $failedAsPlanned) { throw '意図した更新失敗が発生しませんでした。' }

  $restoredActive = Get-Content -LiteralPath $activePath -Raw | ConvertFrom-Json
  $owned = @(Get-CimInstance Win32_Process | Where-Object {
    $_.Name -in @('node.exe', 'mcp-node.exe') -and $_.CommandLine -like '*Ryuko\KeyVault*'
  })
  $daemonCount = @($owned | Where-Object Name -eq 'node.exe').Count
  $proxyCount = @($owned | Where-Object Name -eq 'mcp-node.exe').Count
  $tokenHash = (Get-FileHash -LiteralPath $tokenPath -Algorithm SHA256).Hash
  if ($restoredActive.packageId -ne $previousActive.packageId -or
      $restoredActive.releasePath -ne $previousActive.releasePath -or
      $daemonCount -ne 1 -or $proxyCount -ne 0 -or $tokenHash -ne $previousTokenHash) {
    throw '失敗更新後のrollback検証に失敗しました。'
  }
  & (Join-Path $installRoot 'Health-KeyVault.ps1')
  [pscustomobject]@{
    attemptedPackageId = $manifest.packageId
    restoredPackageId = $restoredActive.packageId
    daemonCount = $daemonCount
    proxyCount = $proxyCount
    tokenFileUnchanged = $true
  }
} finally {
  if (Test-Path -LiteralPath $temporaryRoot) { Remove-Item -LiteralPath $temporaryRoot -Recurse -Force }
}
