. (Join-Path $PSScriptRoot 'Common.ps1')
$root = Get-KeyVaultBrokerToken
$key = [Convert]::FromBase64String($root.Replace('-', '+').Replace('_', '/') + '=')
$root = $null
$hmac = [Security.Cryptography.HMACSHA256]::new($key)
try {
  $token = ConvertTo-KeyVaultBase64Url $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes('key-vault/broker-extension/v1'))
} finally {
  $hmac.Dispose()
  [Array]::Clear($key, 0, $key.Length)
}
try {
  Set-Clipboard -Value $token
  Write-Host '連携tokenをクリップボードへコピーしました。拡張の設定画面へ貼り付けてください。'
  Write-Host '90秒後、まだ同じ内容ならクリップボードから自動消去します。tokenをチャットや共有フォルダへ貼らないでください。'
  for ($remaining = 90; $remaining -gt 0; $remaining--) {
    Start-Sleep -Seconds 1
    try { if ((Get-Clipboard -Raw) -ne $token) { break } } catch { break }
  }
  try { if ((Get-Clipboard -Raw) -eq $token) { Set-Clipboard -Value '' } } catch { }
} finally { $token = $null }
