param([switch]$Foreground, [switch]$ShowRecovery)
. (Join-Path $PSScriptRoot 'Common.ps1')

$active = Get-KeyVaultActiveState
$release = $active.releasePath
$manifest = Test-KeyVaultPackageManifest -PackageRoot $release
$atomicReplaceHelper = Get-KeyVaultAtomicReplaceHelper -PackageRoot $release -Manifest $manifest
try { Initialize-KeyVaultBrokerToken }
catch {
  if ($ShowRecovery -and $_.Exception.Message -eq $script:KeyVaultTokenRecovery) {
    Add-Type -AssemblyName System.Windows.Forms
    [void][Windows.Forms.MessageBox]::Show($script:KeyVaultTokenRecovery, 'Key-Vault — 接続の復旧', 'OK', 'Error')
  }
  throw
}
if (Test-KeyVaultHealth -Quiet -ExpectedPackageId $active.packageId -ExpectedReleasePath $release) { exit 0 }
$node = Join-Path $release 'runtime\node.exe'
$daemon = Join-Path $release 'broker\dist\daemon.js'
if (-not (Test-Path -LiteralPath $node -PathType Leaf) -or -not (Test-Path -LiteralPath $daemon -PathType Leaf)) { throw 'The active Key Vault broker release is incomplete.' }
$token = Get-KeyVaultBrokerToken
try {
  $env:KV_BROKER_TOKEN = $token
  $env:KV_BROKER_PORT = '7341'
  $env:KV_BROKER_EXTENSION_ORIGIN = $script:KeyVaultExtensionOrigin
  $env:KV_BROKER_PACKAGE_ID = $active.packageId
  $env:KV_BROKER_RELEASE_PATH = $release
  $env:KV_BROKER_ATOMIC_REPLACE_PATH = $atomicReplaceHelper.path
  $env:KV_BROKER_ATOMIC_REPLACE_SHA256 = $atomicReplaceHelper.sha256
  $env:NODE_OPTIONS = '--report-exclude-env'
  if ($Foreground) { & $node $daemon; exit $LASTEXITCODE }
  $process = Start-Process -FilePath $node -ArgumentList @($daemon) -WorkingDirectory (Split-Path $daemon) -WindowStyle Hidden -PassThru
  [IO.File]::WriteAllText($script:KeyVaultPidFile, [string]$process.Id, [Text.UTF8Encoding]::new($false))
} finally {
  $env:KV_BROKER_TOKEN = $null; $env:KV_BROKER_PORT = $null; $env:KV_BROKER_EXTENSION_ORIGIN = $null; $env:KV_BROKER_PACKAGE_ID = $null; $env:KV_BROKER_RELEASE_PATH = $null; $env:KV_BROKER_ATOMIC_REPLACE_PATH = $null; $env:KV_BROKER_ATOMIC_REPLACE_SHA256 = $null; $env:NODE_OPTIONS = $null; $token = $null
}
for ($attempt = 0; $attempt -lt 20; $attempt++) { Start-Sleep -Milliseconds 250; if (Test-KeyVaultHealth -Quiet -ExpectedPackageId $active.packageId -ExpectedReleasePath $release) { exit 0 } }
throw 'Key Vault broker did not become healthy.'
