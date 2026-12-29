[CmdletBinding()] param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

function New-RoundedPath([Drawing.RectangleF]$rectangle, [single]$radius) {
  $path = [Drawing.Drawing2D.GraphicsPath]::new()
  $diameter = $radius * 2
  $path.AddArc($rectangle.X, $rectangle.Y, $diameter, $diameter, 180, 90)
  $path.AddArc($rectangle.Right - $diameter, $rectangle.Y, $diameter, $diameter, 270, 90)
  $path.AddArc($rectangle.Right - $diameter, $rectangle.Bottom - $diameter, $diameter, $diameter, 0, 90)
  $path.AddArc($rectangle.X, $rectangle.Bottom - $diameter, $diameter, $diameter, 90, 90)
  $path.CloseFigure()
  return $path
}

$iconDirectory = Join-Path $PSScriptRoot 'icons'
New-Item -ItemType Directory -Force -Path $iconDirectory | Out-Null
foreach ($size in @(16, 32, 48, 128)) {
  $bitmap = [Drawing.Bitmap]::new($size, $size, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $graphics = [Drawing.Graphics]::FromImage($bitmap)
  try {
    $graphics.Clear([Drawing.Color]::Transparent)
    $graphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $scale = $size / 128.0
    $outer = [Drawing.RectangleF]::new(4 * $scale, 4 * $scale, 120 * $scale, 120 * $scale)
    $door = [Drawing.RectangleF]::new(24 * $scale, 20 * $scale, 80 * $scale, 88 * $scale)
    $outerPath = New-RoundedPath $outer (22 * $scale)
    $doorPath = New-RoundedPath $door (12 * $scale)
    $outerBrush = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(255, 9, 27, 34))
    $doorBrush = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(255, 22, 59, 53))
    $accentPen = [Drawing.Pen]::new([Drawing.Color]::FromArgb(255, 105, 222, 171), [Math]::Max(1.2, 5 * $scale))
    $accentBrush = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(255, 116, 230, 181))
    $keyBrush = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(255, 8, 26, 32))
    try {
      $graphics.FillPath($outerBrush, $outerPath)
      $graphics.FillPath($doorBrush, $doorPath)
      $graphics.DrawPath($accentPen, $doorPath)
      foreach ($y in @(34, 94)) { $graphics.FillEllipse($accentBrush, 32 * $scale, $y * $scale, 6 * $scale, 6 * $scale) }
      $graphics.FillEllipse($accentBrush, 54 * $scale, 47 * $scale, 20 * $scale, 20 * $scale)
      $keyhole = [Drawing.PointF[]]@(
        [Drawing.PointF]::new(60 * $scale, 62 * $scale),
        [Drawing.PointF]::new(68 * $scale, 62 * $scale),
        [Drawing.PointF]::new(72 * $scale, 84 * $scale),
        [Drawing.PointF]::new(56 * $scale, 84 * $scale)
      )
      $graphics.FillPolygon($keyBrush, $keyhole)
      $graphics.FillEllipse($keyBrush, 59 * $scale, 52 * $scale, 10 * $scale, 10 * $scale)
    } finally {
      $outerPath.Dispose(); $doorPath.Dispose(); $outerBrush.Dispose(); $doorBrush.Dispose(); $accentPen.Dispose(); $accentBrush.Dispose(); $keyBrush.Dispose()
    }
    $path = Join-Path $iconDirectory "icon$size.png"
    $bitmap.Save($path, [Drawing.Imaging.ImageFormat]::Png)
  } finally {
    $graphics.Dispose(); $bitmap.Dispose()
  }
}
