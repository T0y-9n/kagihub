. (Join-Path $PSScriptRoot 'Common.ps1')
$active = Get-KeyVaultActiveState
$release = $active.releasePath
$manifest = Get-Content -LiteralPath (Join-Path $release 'package-manifest.json') -Raw | ConvertFrom-Json
Write-Host "Key Vault PC package: $($manifest.packageId.Substring(0, 12))"
Write-Host "Extension ID: $script:KeyVaultExtensionId"
if (-not (Test-KeyVaultHealth -ExpectedPackageId $active.packageId -ExpectedReleasePath $release)) { exit 1 }
Write-Host 'localhost限定・認証付きpreflight: 合格' -ForegroundColor Green
