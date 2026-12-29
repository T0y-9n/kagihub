[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-ProtectedPath([string]$path) {
  $item = Get-Item -LiteralPath $path -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Unexpected reparse point.'
  }
  $acl = Get-Acl -LiteralPath $path
  $trusted = @('S-1-5-32-544', 'S-1-5-18')
  if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {
    throw 'Untrusted owner.'
  }
  $writeAccess = 0x500D0156
  foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq 'Allow' -and
        ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and
        ([int]$rule.FileSystemRights -band $writeAccess) -and
        $rule.IdentityReference.Value -notin $trusted) {
      throw 'Untrusted writer.'
    }
  }
}

try {
  # Only administrator-controlled legacy settings may become machine-wide policy.
  $settings = @{}
  foreach ($name in 'KV_SERVER_INSTALL_IDENTITIES', 'KV_SERVER_INSTALL_SSH_TIMEOUT_MS', 'KV_SERVER_INSTALL_REQUEST_TTL_MS') {
    $value = [Environment]::GetEnvironmentVariable($name, 'Machine')
    if (-not [string]::IsNullOrEmpty($value)) { $settings[$name] = $value }
  }
  if ($settings.Count -eq 0) { exit 0 }

  $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
  $root = Get-Item -LiteralPath $programData -Force
  if (-not $root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Invalid common data folder.'
  }
  $directory = Join-Path $root.FullName 'Ryuko.KeyVault'
  $destination = Join-Path $directory 'server-install.json'
  $administrators = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')

  if (-not (Test-Path -LiteralPath $directory)) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)')
    [void][IO.Directory]::CreateDirectory($directory, $acl)
  }
  Assert-ProtectedPath $directory
  if (Test-Path -LiteralPath $destination) {
    Assert-ProtectedPath $destination
    exit 0
  }

  if ($settings.ContainsKey('KV_SERVER_INSTALL_IDENTITIES')) {
    $raw = $settings['KV_SERVER_INSTALL_IDENTITIES']
    if (-not $raw.TrimStart().StartsWith('{')) { throw 'Invalid host mapping.' }
    $mapping = ConvertFrom-Json -InputObject $raw
    foreach ($entry in $mapping.PSObject.Properties) {
      if ($entry.Name -cnotmatch '^[a-z0-9-]+(?:\.[a-z0-9-]+)*$' -or
          $entry.Value -isnot [string] -or $entry.Value -notmatch '^(?:[a-z]:[\\/]|[\\/]{2}[^\\/])' -or
          $entry.Value.IndexOf([char]0) -ne -1) {
        throw 'Invalid host mapping.'
      }
    }
  }
  foreach ($name in 'KV_SERVER_INSTALL_SSH_TIMEOUT_MS', 'KV_SERVER_INSTALL_REQUEST_TTL_MS') {
    if (-not $settings.ContainsKey($name)) { continue }
    $value = $settings[$name]
    if ($value -notmatch '^[0-9]+$' -or [double]$value -lt 1 -or [double]$value -gt 120000) {
      throw 'Invalid timeout.'
    }
  }
  $encoding = [Text.UTF8Encoding]::new($false)
  $json = $settings | ConvertTo-Json -Compress
  if ($encoding.GetByteCount($json) -gt 65536) { throw 'Server settings are too large.' }
  $staged = Join-Path $directory ([Guid]::NewGuid().ToString('N') + '.new')
  try {
    [IO.File]::WriteAllText($staged, $json, $encoding)
    $acl = Get-Acl -LiteralPath $staged
    $acl.SetOwner($administrators)
    Set-Acl -LiteralPath $staged -AclObject $acl
    Assert-ProtectedPath $staged
    [IO.File]::Move($staged, $destination)
  } finally {
    if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged -Force }
  }
  exit 0
} catch {
  # PowerShell's JSON and filesystem errors can include deployment values.
  [Console]::Error.WriteLine('Key Vault: server install settings migration failed.')
  exit 1
}
