Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security

$script:KeyVaultExtensionId = 'ldpehloghmdpjckjofcmliembdjnhmkb'
$script:KeyVaultExtensionOrigin = "chrome-extension://$script:KeyVaultExtensionId"
$script:KeyVaultInstallRoot = Join-Path $env:LOCALAPPDATA 'Ryuko\KeyVault'
$script:KeyVaultStateRoot = Join-Path $script:KeyVaultInstallRoot '.state'
$script:KeyVaultActiveFile = Join-Path $script:KeyVaultStateRoot 'active.json'
$script:KeyVaultSecretFile = Join-Path $script:KeyVaultStateRoot 'broker-token.dpapi'
$script:KeyVaultPidFile = Join-Path $script:KeyVaultStateRoot 'broker.pid'
$script:KeyVaultRunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$script:KeyVaultRunName = 'RyukoKeyVaultBroker'
$script:KeyVaultEntropy = [Text.Encoding]::UTF8.GetBytes('Ryuko-KeyVault-Broker-v1')
$script:KeyVaultTokenRecovery = '接続用の保護ファイルを開けないため、Key-Vault の仲介を停止しました。同じ Windows アカウントで開き直してください。直らない場合は、仲介を終了し、そのアカウントで作った最後の正常な broker-token.dpapi のバックアップを元の場所へ戻してから、起動してください。'

function Get-KeyVaultActiveState {
  if (-not (Test-Path -LiteralPath $script:KeyVaultActiveFile -PathType Leaf)) { throw 'Key Vault is not installed for this Windows user.' }
  $active = Get-Content -LiteralPath $script:KeyVaultActiveFile -Raw | ConvertFrom-Json
  if ($active.PSObject.Properties.Name.Count -ne 2 -or -not $active.packageId -or -not $active.releasePath) { throw 'The local Key Vault activation state is invalid.' }
  $root = [IO.Path]::GetFullPath($script:KeyVaultInstallRoot + [IO.Path]::DirectorySeparatorChar)
  $release = [IO.Path]::GetFullPath([string]$active.releasePath)
  if ($active.packageId -notmatch '^[a-f0-9]{64}$' -or -not $release.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $release -PathType Container) -or (Split-Path $release -Leaf) -ne $active.packageId) { throw 'The active Key Vault release path is invalid.' }
  return @{ packageId = [string]$active.packageId; releasePath = $release }
}

function Get-KeyVaultActiveRelease { return (Get-KeyVaultActiveState).releasePath }

function Read-KeyVaultProtectedToken {
  $protected = [Convert]::FromBase64String([IO.File]::ReadAllText($script:KeyVaultSecretFile).Trim())
  try {
    $plain = [System.Security.Cryptography.ProtectedData]::Unprotect($protected, $script:KeyVaultEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    try { return [Text.Encoding]::UTF8.GetString($plain) }
    finally { [Array]::Clear($plain, 0, $plain.Length) }
  } finally { [Array]::Clear($protected, 0, $protected.Length) }
}

function Get-KeyVaultBrokerToken {
  param([switch]$AllowPreviousGeneration)
  try {
    $token = Read-KeyVaultProtectedToken
    if ($token -cmatch '\Av2:([A-Za-z0-9_-]{43})\z') { return $Matches[1] }
    if ($AllowPreviousGeneration -and $token -cmatch '\A[A-Za-z0-9_-]{43}\z') { return $token }
  } catch { throw $script:KeyVaultTokenRecovery }
  throw $script:KeyVaultTokenRecovery
}

function Write-KeyVaultProtectedToken {
  param([switch]$Replace)
  $plain = New-Object byte[] 32
  $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try { $random.GetBytes($plain) } finally { $random.Dispose() }
  try {
    $token = [Convert]::ToBase64String($plain).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $tokenBytes = [Text.Encoding]::UTF8.GetBytes("v2:$token")
    try { $protected = [System.Security.Cryptography.ProtectedData]::Protect($tokenBytes, $script:KeyVaultEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser) }
    finally { [Array]::Clear($tokenBytes, 0, $tokenBytes.Length); $token = $null }
    $temporary = "$script:KeyVaultSecretFile.new"
    try {
      $bytes = [Text.Encoding]::ASCII.GetBytes([Convert]::ToBase64String($protected))
      $file = [IO.FileStream]::new($temporary, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
      try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) }
      finally { $file.Dispose() }
      if ($Replace) {
        [IO.File]::Replace($temporary, $script:KeyVaultSecretFile, [NullString]::Value)
      } else {
        [IO.File]::Move($temporary, $script:KeyVaultSecretFile)
      }
    } finally {
      [Array]::Clear($protected, 0, $protected.Length)
      [IO.File]::Delete($temporary)
    }
  } finally { [Array]::Clear($plain, 0, $plain.Length) }
}

function Initialize-KeyVaultBrokerToken {
  param([switch]$AllowCreate)
  $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $mutex = [Threading.Mutex]::new($false, "Global\Ryuko.KeyVault.BrokerToken.$sid")
  $locked = $false
  try {
    try { $locked = $mutex.WaitOne([TimeSpan]::FromSeconds(5)) }
    catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw $script:KeyVaultTokenRecovery }
    try { $previous = Read-KeyVaultProtectedToken }
    catch [IO.FileNotFoundException] {
      if (-not $AllowCreate) { throw }
      $previous = $null
    }
    if ($previous -cmatch '\Av2:[A-Za-z0-9_-]{43}\z') { return }
    if ($null -ne $previous -and $previous -cnotmatch '\A[A-Za-z0-9_-]{43}\z') { throw $script:KeyVaultTokenRecovery }
    Write-KeyVaultProtectedToken -Replace:($null -ne $previous)
  } catch { throw $script:KeyVaultTokenRecovery }
  finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
  }
}

function Protect-KeyVaultStateAcl {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  & icacls.exe $script:KeyVaultStateRoot '/inheritance:r' '/grant:r' "${identity}:(OI)(CI)F" 'SYSTEM:(OI)(CI)F' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Could not protect the local Key Vault state directory.' }
}

function ConvertTo-KeyVaultBase64Url([byte[]]$Value) { return [Convert]::ToBase64String($Value).TrimEnd('=').Replace('+', '-').Replace('/', '_') }

function Get-KeyVaultAuthProof([string]$Token, [object[]]$Fields) {
  $canonical = ($Fields | ForEach-Object { $value = [string]$_; "$([Text.Encoding]::UTF8.GetByteCount($value)):$value" }) -join ''
  $key = [Convert]::FromBase64String($Token.Replace('-', '+').Replace('_', '/') + '=')
  $hmac = [Security.Cryptography.HMACSHA256]::new($key)
  try { return ConvertTo-KeyVaultBase64Url $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical)) }
  finally { $hmac.Dispose(); [Array]::Clear($key, 0, $key.Length) }
}

function Test-KeyVaultProofEqual([string]$Expected, [string]$Actual) {
  if ($Expected.Length -ne $Actual.Length) { return $false }
  $difference = 0
  for ($index = 0; $index -lt $Expected.Length; $index++) { $difference = $difference -bor ([int][char]$Expected[$index] -bxor [int][char]$Actual[$index]) }
  return $difference -eq 0
}

function Test-KeyVaultHealth {
  param([switch]$Quiet, [string]$ExpectedPackageId, [string]$ExpectedReleasePath, [switch]$AllowPreviousGeneration)
  if (-not $ExpectedPackageId -or -not $ExpectedReleasePath) { $active = Get-KeyVaultActiveState; $ExpectedPackageId = $active.packageId; $ExpectedReleasePath = $active.releasePath }
  $token = Get-KeyVaultBrokerToken -AllowPreviousGeneration:$AllowPreviousGeneration
  try {
    $response = Invoke-RestMethod -Method Get -Uri 'http://127.0.0.1:7341/v1/health' -MaximumRedirection 0 -TimeoutSec 3
    $healthy = $response.status -eq 'ok' -and $response.bind -eq '127.0.0.1' -and $response.packageId -eq $ExpectedPackageId -and [IO.Path]::GetFullPath([string]$response.releasePath) -eq [IO.Path]::GetFullPath($ExpectedReleasePath)
    if ($healthy) {
      $nonceBytes = New-Object byte[] 24; $random = [Security.Cryptography.RandomNumberGenerator]::Create()
      try { $random.GetBytes($nonceBytes) } finally { $random.Dispose() }
      $clientNonce = ConvertTo-KeyVaultBase64Url $nonceBytes; [Array]::Clear($nonceBytes, 0, $nonceBytes.Length)
      $challenge = Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:7341/v1/auth/challenge?client=local&clientNonce=$clientNonce" -MaximumRedirection 0 -TimeoutSec 3
      $serverExpected = Get-KeyVaultAuthProof $token @(1, 'server-challenge', 'local', $challenge.bootId, $challenge.challengeNonce, $clientNonce, $challenge.expiresAt)
      if ($challenge.version -ne 1 -or $challenge.clientKind -ne 'local' -or $challenge.clientNonce -ne $clientNonce -or $challenge.expiresAt -le [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -or -not (Test-KeyVaultProofEqual $serverExpected ([string]$challenge.serverProof))) { $healthy = $false }
      if ($healthy) {
        $emptyHash = (New-Object Security.Cryptography.SHA256Managed).ComputeHash((New-Object byte[] 0)); $bodyHash = ([BitConverter]::ToString($emptyHash)).Replace('-', '').ToLowerInvariant(); [Array]::Clear($emptyHash, 0, $emptyHash.Length)
        $path = '/v1/auth/verify'; $requestProof = Get-KeyVaultAuthProof $token @(1, 'request', 'local', $challenge.bootId, $challenge.challengeNonce, $clientNonce, $challenge.expiresAt, 'GET', $path, $bodyHash)
        $headers = @{ 'X-KV-Auth-Version'='1'; 'X-KV-Boot-Id'=$challenge.bootId; 'X-KV-Challenge'=$challenge.challengeNonce; 'X-KV-Client-Nonce'=$clientNonce; 'X-KV-Expires-At'=[string]$challenge.expiresAt; 'X-KV-Body-SHA256'=$bodyHash; 'X-KV-Signature'=$requestProof }
        $verified = Invoke-WebRequest -UseBasicParsing -Method Get -Uri "http://127.0.0.1:7341$path" -Headers $headers -MaximumRedirection 0 -TimeoutSec 3
        $responseHashBytes = (New-Object Security.Cryptography.SHA256Managed).ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$verified.Content)); $responseHash = ([BitConverter]::ToString($responseHashBytes)).Replace('-', '').ToLowerInvariant(); [Array]::Clear($responseHashBytes, 0, $responseHashBytes.Length)
        $responseExpected = Get-KeyVaultAuthProof $token @(1, 'response', 'local', $challenge.bootId, $challenge.challengeNonce, $clientNonce, $challenge.expiresAt, [int]$verified.StatusCode, $responseHash)
        $healthy = $verified.StatusCode -eq 200 -and (Test-KeyVaultProofEqual $responseExpected ([string]$verified.Headers['X-KV-Response-Proof']))
      }
    }
    if (-not $Quiet) { if ($healthy) { Write-Host 'Key Vault broker: 正常' -ForegroundColor Green } else { Write-Host 'Key Vault broker: 応答形式が不正です' -ForegroundColor Red } }
    return $healthy
  } catch {
    if (-not $Quiet) { Write-Host 'Key Vault broker: 停止中または接続できません' -ForegroundColor Red }
    return $false
  } finally { $token = $null }
}

function Stop-KeyVaultBroker {
  if (Test-Path -LiteralPath $script:KeyVaultPidFile -PathType Leaf) {
    $pidText = (Get-Content -LiteralPath $script:KeyVaultPidFile -Raw).Trim()
    if ($pidText -match '^\d+$') {
      $brokerPid = [int]$pidText
      $process = Get-CimInstance Win32_Process -Filter "ProcessId=$brokerPid" -ErrorAction SilentlyContinue
      if ($process) {
        if (-not (Test-KeyVaultOwnedProcess $process)) {
          throw 'PID file points to a process that is not the installed Key Vault broker.'
        }
        Stop-Process -Id $brokerPid -Force
        for ($attempt = 0; $attempt -lt 40 -and (Get-Process -Id $brokerPid -ErrorAction SilentlyContinue); $attempt++) { Start-Sleep -Milliseconds 250 }
      }
    }
    Remove-Item -LiteralPath $script:KeyVaultPidFile -Force -ErrorAction SilentlyContinue
  }
  Stop-KeyVaultResidualProcesses
}

function Stop-KeyVaultResidualProcesses {
  $current = [Security.Principal.WindowsIdentity]::GetCurrent().Name.Split('\', 2)
  foreach ($name in @('node.exe','mcp-node.exe')) {
    foreach ($process in (Get-CimInstance Win32_Process -Filter "Name='$name'" -ErrorAction SilentlyContinue)) {
      if (-not (Test-KeyVaultOwnedProcess $process)) { continue }
    $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwner -ErrorAction SilentlyContinue
    if (-not $owner -or $owner.ReturnValue -ne 0 -or $owner.User -ne $current[-1] -or ($current.Count -eq 2 -and $owner.Domain -ne $current[0])) { continue }
    Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue
    for ($attempt = 0; $attempt -lt 40 -and (Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue); $attempt++) { Start-Sleep -Milliseconds 250 }
    }
  }
}

function Test-KeyVaultExactCommandArgument([string]$CommandLine, [string]$Argument) {
  $escaped = [Regex]::Escape([IO.Path]::GetFullPath($Argument))
  return $CommandLine -match "(?:^|\s)(?:`"$escaped`"|$escaped)(?=\s|$)"
}

function Test-KeyVaultOwnedProcess($Process) {
  if (-not $Process -or -not $Process.ExecutablePath -or -not $Process.CommandLine) { return $false }
  $executable = [IO.Path]::GetFullPath([string]$Process.ExecutablePath)
  $mcpNode = [IO.Path]::GetFullPath((Join-Path $script:KeyVaultInstallRoot 'mcp-node.exe'))
  if ($executable -eq $mcpNode) { return Test-KeyVaultExactCommandArgument ([string]$Process.CommandLine) (Join-Path $script:KeyVaultInstallRoot 'Start-KeyVaultMcp.mjs') }
  $releases = [IO.Path]::GetFullPath((Join-Path $script:KeyVaultInstallRoot 'releases') + [IO.Path]::DirectorySeparatorChar)
  if (-not $executable.StartsWith($releases, [StringComparison]::OrdinalIgnoreCase) -or -not $executable.EndsWith('\runtime\node.exe', [StringComparison]::OrdinalIgnoreCase)) { return $false }
  $release = Split-Path (Split-Path $executable -Parent) -Parent
  if ((Split-Path $release -Leaf) -notmatch '^[a-f0-9]{64}$') { return $false }
  $expectedNode = [IO.Path]::GetFullPath((Join-Path $release 'runtime\node.exe'))
  $daemon = [IO.Path]::GetFullPath((Join-Path $release 'broker\dist\daemon.js'))
  return $executable -eq $expectedNode -and (Test-KeyVaultExactCommandArgument ([string]$Process.CommandLine) $daemon)
}

function Test-KeyVaultPackageManifest {
  param([Parameter(Mandatory)][string]$PackageRoot)
  $root = [IO.Path]::GetFullPath($PackageRoot + [IO.Path]::DirectorySeparatorChar)
  $manifestPath = Join-Path $root 'package-manifest.json'
  if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'package-manifest.json is missing.' }
  $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
  if ($manifest.format -ne 'key-vault-windows-pilot' -or $manifest.version -ne 1 -or $manifest.packageId -notmatch '^[a-f0-9]{64}$' -or -not $manifest.files) { throw 'The package manifest is invalid.' }
  $identities = @()
  $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
  foreach ($file in $manifest.files) {
    if ($file.PSObject.Properties.Name.Count -ne 3 -or $file.path -notmatch '^[A-Za-z0-9@._/+\-]+$' -or $file.path.Contains('..') -or $file.sha256 -notmatch '^[a-f0-9]{64}$' -or $file.size -notmatch '^\d+$' -or -not $seen.Add([string]$file.path)) { throw 'The package file list is unsafe.' }
    $candidate = [IO.Path]::GetFullPath((Join-Path $root ([string]$file.path).Replace('/', [IO.Path]::DirectorySeparatorChar)))
    if (-not $candidate.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $candidate -PathType Leaf)) { throw "Package file is missing: $($file.path)" }
    if ((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant() -ne $file.sha256 -or (Get-Item -LiteralPath $candidate).Length -ne [long]$file.size) { throw "Package file verification failed: $($file.path)" }
    $identities += "$($file.path)`n$($file.sha256)`n$($file.size)"
  }
  [void]$seen.Add('package-manifest.json')
  $actual = @(Get-ChildItem -LiteralPath $root -Recurse -File | ForEach-Object { $_.FullName.Substring($root.Length).Replace('\', '/') })
  if ($actual.Count -ne $seen.Count -or @($actual | Where-Object { -not $seen.Contains($_) }).Count -ne 0) { throw 'The package contains unexpected or missing files.' }
  [Array]::Sort($identities, [StringComparer]::Ordinal)
  $identityBytes = [Text.Encoding]::UTF8.GetBytes($identities -join "`n"); $sha = [Security.Cryptography.SHA256]::Create()
  try { $calculatedId = ([BitConverter]::ToString($sha.ComputeHash($identityBytes))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose(); [Array]::Clear($identityBytes, 0, $identityBytes.Length) }
  if ($calculatedId -ne $manifest.packageId) { throw 'The packageId does not match the canonical file identity.' }
  if ($manifest.extensionId -ne $script:KeyVaultExtensionId -or $manifest.node.PSObject.Properties.Name.Count -ne 3 -or $manifest.node.version -ne '24.19.0' -or $manifest.node.npmVersion -ne '11.17.0' -or $manifest.node.archiveSha256 -ne '57f71ab3652e797d84acddc79c81cc9ff1c6ddb2a1974cdb83f00fee9bff4c73') { throw 'The package security floor is obsolete or invalid.' }
  return $manifest
}

function Get-KeyVaultAtomicReplaceHelper {
  param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)]$Manifest
  )
  $root = [IO.Path]::GetFullPath($PackageRoot + [IO.Path]::DirectorySeparatorChar)
  $relative = 'windows/key-vault-atomic-replace.exe'
  $entries = @($Manifest.files | Where-Object { $_.path -eq $relative })
  if ($entries.Count -ne 1) { throw 'The atomic replace helper is missing from the verified package manifest.' }
  $path = [IO.Path]::GetFullPath((Join-Path $root $relative.Replace('/', [IO.Path]::DirectorySeparatorChar)))
  if (-not $path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { throw 'The atomic replace helper path escaped the verified release.' }
  $item = Get-Item -LiteralPath $path -Force
  if (-not $item.PSIsContainer -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
    $sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($sha256 -eq [string]$entries[0].sha256) { return @{ path = $path; sha256 = $sha256 } }
  }
  throw 'The atomic replace helper is not the manifest-verified regular file.'
}
