[CmdletBinding()] param(
  [Parameter(Mandatory)][string]$PackageRoot,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPackageId,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedZipSha256,
  [Parameter(Mandatory)][string]$SourceZipPath,
  [switch]$ExpectTokenRotation
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$workspaceRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$installRoot = Join-Path $env:LOCALAPPDATA 'Ryuko\KeyVault'
$tokenFile = Join-Path $installRoot '.state\broker-token.dpapi'
$outputFile = Join-Path ([IO.Path]::GetTempPath()) "key-vault-hold-$([Guid]::NewGuid().ToString('N')).out"
$errorFile = "$outputFile.err"
$helper = $null

try {
  $beforeTokenHash = (Get-FileHash -LiteralPath $tokenFile -Algorithm SHA256).Hash
  $helper = Start-Process -FilePath (Get-Command node).Source `
    -ArgumentList @((Join-Path $PSScriptRoot 'Hold-KeyVaultMcp.mjs')) `
    -WorkingDirectory $workspaceRoot -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput $outputFile -RedirectStandardError $errorFile
  $deadline = [DateTime]::UtcNow.AddSeconds(15)
  do {
    Start-Sleep -Milliseconds 200
    $ready = if (Test-Path -LiteralPath $outputFile) { Get-Content -LiteralPath $outputFile -Raw } else { '' }
  } while ($ready -notmatch '^READY \d+' -and [DateTime]::UtcNow -lt $deadline)
  if ($ready -notmatch '^READY \d+') { throw '長寿命MCP proxy test processが起動しませんでした。' }

  & (Join-Path $PackageRoot 'windows\Install-KeyVault.ps1') `
    -ExpectedPackageId $ExpectedPackageId -ExpectedZipSha256 $ExpectedZipSha256 -SourceZipPath $SourceZipPath
  [void]$helper.WaitForExit(10000)

  $active = Get-Content -LiteralPath (Join-Path $installRoot '.state\active.json') -Raw | ConvertFrom-Json
  $owned = @(Get-CimInstance Win32_Process | Where-Object {
    $_.Name -in @('node.exe', 'mcp-node.exe') -and $_.CommandLine -like '*Ryuko\KeyVault*'
  })
  $daemonCount = @($owned | Where-Object Name -eq 'node.exe').Count
  $proxyCount = @($owned | Where-Object Name -eq 'mcp-node.exe').Count
  $afterTokenHash = (Get-FileHash -LiteralPath $tokenFile -Algorithm SHA256).Hash
  $tokenRotated = $beforeTokenHash -ne $afterTokenHash
  if ($active.packageId -ne $ExpectedPackageId -or $daemonCount -ne 1 -or $proxyCount -ne 0 -or
      -not $helper.HasExited -or $tokenRotated -ne [bool]$ExpectTokenRotation) {
    throw '更新後のactive identity/process/token保持検証に失敗しました。'
  }
  [pscustomobject]@{
    activePackageId = $active.packageId
    daemonCount = $daemonCount
    proxyCount = $proxyCount
    helperExited = $helper.HasExited
    tokenFileUnchanged = -not $tokenRotated
  }
} finally {
  if ($helper -and -not $helper.HasExited) { Stop-Process -Id $helper.Id -Force -ErrorAction SilentlyContinue }
  Remove-Item -LiteralPath $outputFile, $errorFile -Force -ErrorAction SilentlyContinue
}
