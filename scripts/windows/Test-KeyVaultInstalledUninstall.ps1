[CmdletBinding()] param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$installRoot = Join-Path $env:LOCALAPPDATA 'Ryuko\KeyVault'
$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) "key-vault-unrelated-$([Guid]::NewGuid().ToString('N'))"
$externalProcess = $null
try {
  New-Item -ItemType Directory -Path $temporaryRoot | Out-Null
  $externalNode = Join-Path $temporaryRoot 'mcp-node.exe'
  Copy-Item -LiteralPath (Get-Command node).Source -Destination $externalNode
  $externalProcess = Start-Process -FilePath $externalNode -ArgumentList @('-e', 'setInterval(()=>{},1000)') `
    -WindowStyle Hidden -PassThru
  Start-Sleep -Milliseconds 500
  if ($externalProcess.HasExited) { throw '無関係process fixtureが起動しませんでした。' }

  & (Join-Path $installRoot 'Uninstall-KeyVault.ps1')
  Start-Sleep -Milliseconds 500
  $runItem = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' `
    -Name 'RyukoKeyVaultBroker' -ErrorAction SilentlyContinue
  $owned = @(Get-CimInstance Win32_Process | Where-Object {
    $_.Name -in @('node.exe', 'mcp-node.exe') -and $_.CommandLine -like '*Ryuko\KeyVault*'
  })
  if ((Test-Path -LiteralPath $installRoot) -or $runItem -or $owned.Count -ne 0 -or $externalProcess.HasExited) {
    throw 'uninstall後の削除範囲または無関係process保持検証に失敗しました。'
  }
  [pscustomobject]@{
    installRootRemoved = $true
    autostartRemoved = $true
    keyVaultProcessCount = 0
    unrelatedMcpNodeSurvived = $true
  }
} finally {
  if ($externalProcess -and -not $externalProcess.HasExited) {
    Stop-Process -Id $externalProcess.Id -Force -ErrorAction SilentlyContinue
    [void]$externalProcess.WaitForExit(5000)
  }
  if (Test-Path -LiteralPath $temporaryRoot) { Remove-Item -LiteralPath $temporaryRoot -Recurse -Force }
}
