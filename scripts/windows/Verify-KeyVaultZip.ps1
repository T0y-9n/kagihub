[CmdletBinding()] param(
  [Parameter(Mandatory)][string]$ZipPath,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedZipSha256,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPackageId,
  [Parameter(Mandatory)][string]$OutputDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$zip = [IO.Path]::GetFullPath($ZipPath); $output = [IO.Path]::GetFullPath($OutputDirectory)
if (-not (Test-Path -LiteralPath $zip -PathType Leaf)) { throw '配布ZIPが見つかりません。' }
$verifyMutex = [Threading.Mutex]::new($false, 'Local\Ryuko.KeyVault.WindowsPackageVerify.v1')
$verifyLocked = $false
$staging = "$output.extract-$([Guid]::NewGuid().ToString('N'))"
try {
  # An earlier check that died while it held the lock leaves it to this one.
  try { $verifyLocked = $verifyMutex.WaitOne([TimeSpan]::FromMinutes(5)) }
  catch [Threading.AbandonedMutexException] { $verifyLocked = $true }
  if (-not $verifyLocked) { throw '別のWindows package検証が実行中です。' }
  if (Test-Path -LiteralPath $output) { throw '展開先は存在しない新しいフォルダーを指定してください。' }
  Add-Type -AssemblyName System.IO.Compression
  $stream = [IO.File]::Open($zip, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
  try {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $actualHash = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
    if ($actualHash -ne $ExpectedZipSha256) { throw 'ZIPのSHA-256がOwnerから別経路で受け取った値と一致しません。展開しません。' }
    $stream.Position = 0; $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Read, $true)
    try {
      New-Item -ItemType Directory -Path $staging | Out-Null; $prefix = $staging + [IO.Path]::DirectorySeparatorChar
      foreach ($entry in $archive.Entries) {
        if (-not $entry.FullName.StartsWith('KeyVault-PC/', [StringComparison]::Ordinal) -or $entry.FullName.Contains('..') -or $entry.FullName.Contains('\')) { throw 'ZIPに安全でないentryがあります。' }
        $destination = [IO.Path]::GetFullPath((Join-Path $staging $entry.FullName.Replace('/', [IO.Path]::DirectorySeparatorChar)))
        if (-not $destination.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw 'ZIP entryが展開先の外を指しています。' }
        if ($entry.FullName.EndsWith('/')) { New-Item -ItemType Directory -Force -Path $destination | Out-Null; continue }
        New-Item -ItemType Directory -Force -Path (Split-Path $destination -Parent) | Out-Null
        $input = $entry.Open(); $target = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $input.CopyTo($target) } finally { $target.Dispose(); $input.Dispose() }
      }
    } finally { $archive.Dispose() }
  } finally { $stream.Dispose() }

  $packageRoot = Join-Path $staging 'KeyVault-PC'; $manifestPath = Join-Path $packageRoot 'package-manifest.json'
  if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw '展開後manifestがありません。' }
  $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
  if ($manifest.packageId -ne $ExpectedPackageId) { throw '展開後packageIdがOwnerから別経路で受け取った値と一致しません。' }
  & (Join-Path $packageRoot 'windows\Preflight-KeyVaultPackage.ps1') -ExpectedPackageId $ExpectedPackageId -ExpectedZipSha256 $ExpectedZipSha256 -SourceZipPath $zip
  Move-Item -LiteralPath $staging -Destination $output
} finally {
  if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
  if ($verifyLocked) { $verifyMutex.ReleaseMutex() }
  $verifyMutex.Dispose()
}
$packageRoot = Join-Path $output 'KeyVault-PC'
Write-Host '信頼済みexpected値との照合・安全な展開・preflightが完了しました。' -ForegroundColor Green
Write-Host "次に実行: & '$(Join-Path $packageRoot 'windows\Install-KeyVault.ps1')' -ExpectedPackageId '$ExpectedPackageId' -ExpectedZipSha256 '$ExpectedZipSha256' -SourceZipPath '$zip'"
