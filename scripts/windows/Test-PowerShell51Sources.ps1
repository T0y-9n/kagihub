[CmdletBinding()] param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$failures = @()
foreach ($scriptFile in Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -Filter '*.ps1' -File) {
  $bytes = [IO.File]::ReadAllBytes($scriptFile.FullName)
  if ($bytes.Length -lt 3 -or $bytes[0] -ne 0xEF -or $bytes[1] -ne 0xBB -or $bytes[2] -ne 0xBF) {
    $failures += "$($scriptFile.FullName): UTF-8 BOMがありません。"
    continue
  }
  $tokens = $null
  $parseErrors = $null
  [Management.Automation.Language.Parser]::ParseFile($scriptFile.FullName, [ref]$tokens, [ref]$parseErrors) | Out-Null
  foreach ($parseError in $parseErrors) { $failures += "$($scriptFile.FullName): $($parseError.Message)" }
}
if ($failures.Count -gt 0) { throw ($failures -join [Environment]::NewLine) }
Write-Host "Windows PowerShell $($PSVersionTable.PSVersion) UTF-8 BOM / parser: 合格" -ForegroundColor Green
