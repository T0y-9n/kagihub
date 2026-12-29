[CmdletBinding()] param(
  [string]$OutputDirectory,
  [string]$NodeRuntimeZip,
  [switch]$DownloadPinnedNodeRuntime
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$workspace = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $workspace 'artifacts\windows' }
$extensionRoot = Join-Path $workspace 'extension'
$brokerRoot = Join-Path $workspace 'broker'
$tauriRoot = Join-Path $workspace 'src-tauri'
$payloadRoot = Join-Path $PSScriptRoot 'payload'
$nodeVersion = '24.19.0'
$nodeArchiveName = "node-v$nodeVersion-win-x64.zip"
$nodeArchiveHash = '57f71ab3652e797d84acddc79c81cc9ff1c6ddb2a1974cdb83f00fee9bff4c73'
$fixedTimestamp = [DateTimeOffset]::Parse('2026-08-14T00:00:00Z')
$buildMutex = [Threading.Mutex]::new($false, 'Local\Ryuko.KeyVault.WindowsPackageBuild.v1')
$buildLocked = $false

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows x64でのみパイロットパッケージを作成できます。' }
if ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [Runtime.InteropServices.Architecture]::X64) { throw 'Windows x64 runtimeが必要です。' }
foreach ($required in @($extensionRoot, $brokerRoot, $tauriRoot, $payloadRoot)) { if (-not (Test-Path -LiteralPath $required -PathType Container)) { throw "Missing source directory: $required" } }

if (-not $NodeRuntimeZip) {
  $cacheRoot = Join-Path $env:LOCALAPPDATA 'Ryuko\KeyVaultBuildCache'
  $NodeRuntimeZip = Join-Path $cacheRoot $nodeArchiveName
  if (-not (Test-Path -LiteralPath $NodeRuntimeZip)) {
    if (-not $DownloadPinnedNodeRuntime) { throw "公式Node runtime ZIPを -NodeRuntimeZip で指定するか、-DownloadPinnedNodeRuntime を明示してください: $nodeArchiveName" }
    New-Item -ItemType Directory -Force -Path $cacheRoot | Out-Null
    Invoke-WebRequest -UseBasicParsing -Uri "https://nodejs.org/dist/v$nodeVersion/$nodeArchiveName" -OutFile $NodeRuntimeZip
  }
}
$NodeRuntimeZip = [IO.Path]::GetFullPath($NodeRuntimeZip)
if ((Get-FileHash -LiteralPath $NodeRuntimeZip -Algorithm SHA256).Hash.ToLowerInvariant() -ne $nodeArchiveHash) { throw 'Node runtime ZIPのSHA-256が固定値と一致しません。' }

$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ("key-vault-windows-build-" + [Guid]::NewGuid().ToString('N'))
$stage = Join-Path $temporaryRoot 'KeyVault-PC'
try {
  # An earlier build that died while it held the lock leaves it to this one.
  try { $buildLocked = $buildMutex.WaitOne([TimeSpan]::FromMinutes(5)) }
  catch [Threading.AbandonedMutexException] { $buildLocked = $true }
  if (-not $buildLocked) { throw '別のWindows package buildが実行中です。' }
  New-Item -ItemType Directory -Path $stage, (Join-Path $stage 'extension'), (Join-Path $stage 'broker'), (Join-Path $stage 'runtime'), (Join-Path $stage 'windows') | Out-Null

  $nodeExtract = Join-Path $temporaryRoot 'node-runtime'
  Expand-Archive -LiteralPath $NodeRuntimeZip -DestinationPath $nodeExtract
  $nodeRoot = Get-ChildItem -LiteralPath $nodeExtract -Directory | Select-Object -First 1
  if (-not $nodeRoot -or -not (Test-Path -LiteralPath (Join-Path $nodeRoot.FullName 'node.exe')) -or -not (Test-Path -LiteralPath (Join-Path $nodeRoot.FullName 'npm.cmd')) -or -not (Test-Path -LiteralPath (Join-Path $nodeRoot.FullName 'LICENSE'))) { throw 'Node runtime archive layout is invalid.' }
  $pinnedNpm = Join-Path $nodeRoot.FullName 'npm.cmd'
  $npmVersion = (& $pinnedNpm --version).Trim()

  $brokerBuild = Join-Path $temporaryRoot 'broker-build'
  New-Item -ItemType Directory -Path $brokerBuild | Out-Null
  foreach ($name in @('package.json','package-lock.json','tsconfig.json')) { Copy-Item -LiteralPath (Join-Path $brokerRoot $name) -Destination $brokerBuild }
  Copy-Item -LiteralPath (Join-Path $brokerRoot 'src') -Destination $brokerBuild -Recurse
  & $pinnedNpm ci --ignore-scripts --prefix $brokerBuild
  if ($LASTEXITCODE -ne 0) { throw 'clean broker dependency install failed.' }
  & $pinnedNpm run build --prefix $brokerBuild
  if ($LASTEXITCODE -ne 0) { throw 'broker build failed.' }

  $cargo = Get-Command cargo.exe -ErrorAction Stop
  & $cargo.Source build --locked --release --manifest-path (Join-Path $tauriRoot 'Cargo.toml') --bin key-vault-atomic-replace
  if ($LASTEXITCODE -ne 0) { throw 'atomic replace helper build failed.' }
  $atomicReplaceHelper = Join-Path $tauriRoot 'target\release\key-vault-atomic-replace.exe'
  if (-not (Test-Path -LiteralPath $atomicReplaceHelper -PathType Leaf)) { throw 'atomic replace helper output is missing.' }

  # The desktop setup and the browser builds ship this same list, so a new extension file cannot be left out here.
  $pinnedNode = Join-Path $nodeRoot.FullName 'node.exe'
  $extensionFiles = @(& $pinnedNode (Join-Path $workspace 'scripts\desktop\extension-runtime.mjs') $extensionRoot)
  if ($LASTEXITCODE -ne 0 -or $extensionFiles.Count -eq 0) { throw 'extension file list failed.' }
  foreach ($relative in $extensionFiles) {
    $source = Join-Path $extensionRoot $relative
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Missing extension runtime asset: $relative" }
    $destination = Join-Path (Join-Path $stage 'extension') $relative
    $destinationDirectory = Split-Path -Parent $destination
    New-Item -ItemType Directory -Force -Path $destinationDirectory | Out-Null
    Copy-Item -LiteralPath $source -Destination $destination
  }

  Copy-Item -LiteralPath (Join-Path $brokerBuild 'dist') -Destination (Join-Path $stage 'broker') -Recurse
  Copy-Item -LiteralPath (Join-Path $brokerRoot 'package.json') -Destination (Join-Path $stage 'broker\package.json')
  Copy-Item -LiteralPath (Join-Path $brokerRoot 'package-lock.json') -Destination (Join-Path $stage 'broker\package-lock.json')
  & $pinnedNpm ci --omit=dev --ignore-scripts --prefix (Join-Path $stage 'broker')
  if ($LASTEXITCODE -ne 0) { throw 'production dependency install failed.' }

  Copy-Item -LiteralPath (Join-Path $nodeRoot.FullName 'node.exe') -Destination (Join-Path $stage 'runtime\node.exe')
  Copy-Item -LiteralPath (Join-Path $nodeRoot.FullName 'LICENSE') -Destination (Join-Path $stage 'runtime\NODE-LICENSE.txt')

  Get-ChildItem -LiteralPath $payloadRoot -File | ForEach-Object {
    $destination = Join-Path (Join-Path $stage 'windows') $_.Name
    Copy-Item -LiteralPath $_.FullName -Destination $destination
    if ($_.Extension -eq '.ps1') { $text = [IO.File]::ReadAllText($destination); [IO.File]::WriteAllText($destination, $text, [Text.UTF8Encoding]::new($true)) }
  }
  Copy-Item -LiteralPath $atomicReplaceHelper -Destination (Join-Path $stage 'windows\key-vault-atomic-replace.exe')

  $relativePaths = @(Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object { $_.FullName.Substring($stage.Length + 1).Replace('\', '/') })
  [Array]::Sort($relativePaths, [StringComparer]::Ordinal)
  $files = @($relativePaths | ForEach-Object {
    $source = Join-Path $stage $_.Replace('/', [IO.Path]::DirectorySeparatorChar)
    [ordered]@{ path = $_; sha256 = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant(); size = (Get-Item -LiteralPath $source).Length }
  })
  $identityText = ($files | ForEach-Object { "$($_.path)`n$($_.sha256)`n$($_.size)" }) -join "`n"
  $identityBytes = [Text.Encoding]::UTF8.GetBytes($identityText)
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { $packageId = ([BitConverter]::ToString($sha.ComputeHash($identityBytes))).Replace('-', '').ToLowerInvariant() }
  finally { $sha.Dispose(); [Array]::Clear($identityBytes, 0, $identityBytes.Length) }
  $manifest = [ordered]@{ format = 'key-vault-windows-pilot'; version = 1; packageId = $packageId; extensionId = 'ldpehloghmdpjckjofcmliembdjnhmkb'; node = [ordered]@{ version = $nodeVersion; archiveSha256 = $nodeArchiveHash; npmVersion = $npmVersion }; files = $files }
  [IO.File]::WriteAllText((Join-Path $stage 'package-manifest.json'), ($manifest | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))

  Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object { $_.LastWriteTimeUtc = $fixedTimestamp.UtcDateTime }
  New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
  $zipPath = Join-Path ([IO.Path]::GetFullPath($OutputDirectory)) "KeyVault-PC-$($packageId.Substring(0,12)).zip"
  if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
  Add-Type -AssemblyName System.IO.Compression
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $stream = [IO.File]::Open($zipPath, [IO.FileMode]::CreateNew)
  try {
    $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create, $false)
    try {
      $zipRelativePaths = @(Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object { $_.FullName.Substring($stage.Length + 1).Replace('\', '/') })
      [Array]::Sort($zipRelativePaths, [StringComparer]::Ordinal)
      foreach ($relative in $zipRelativePaths) {
        $file = Get-Item -LiteralPath (Join-Path $stage $relative.Replace('/', [IO.Path]::DirectorySeparatorChar))
        $entry = $archive.CreateEntry("KeyVault-PC/$relative", [IO.Compression.CompressionLevel]::Optimal)
        $entry.LastWriteTime = $fixedTimestamp
        $input = [IO.File]::OpenRead($file.FullName)
        $output = $entry.Open()
        try { $input.CopyTo($output) } finally { $output.Dispose(); $input.Dispose() }
      }
    } finally { $archive.Dispose() }
  } finally { $stream.Dispose() }
  Write-Host "WindowsパイロットZIP: $zipPath"
  Write-Host "SHA-256: $((Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant())"
  Write-Host '署名済みCRX／Edge Storeパッケージではありません。'
} finally {
  if (Test-Path -LiteralPath $temporaryRoot) {
    $resolved = [IO.Path]::GetFullPath($temporaryRoot)
    if (-not $resolved.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()), [StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing to remove unexpected build directory.' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
  }
  if ($buildLocked) { $buildMutex.ReleaseMutex() }
  $buildMutex.Dispose()
}
