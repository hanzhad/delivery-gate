param([switch]$NoSetup)
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.IO.Compression.FileSystem
$HomeDir = if ($env:DELIVERY_GATE_HOME) { $env:DELIVERY_GATE_HOME } else { Join-Path $HOME ".delivery-gate" }
$Version = if ($env:DELIVERY_GATE_VERSION) { $env:DELIVERY_GATE_VERSION } else { "latest" }
$Repo = if ($env:DELIVERY_GATE_REPO) { $env:DELIVERY_GATE_REPO } else { "hanzhad/delivery-gate" }
$Asset = "delivery-gate-windows-amd64.zip"
$BaseUrl = if ($Version -eq "latest") { "https://github.com/$Repo/releases/latest/download" } else { "https://github.com/$Repo/releases/download/$Version" }
$BinDir = Join-Path $HomeDir "bin"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("dg-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null
try {
  $ZipPath = Join-Path $TmpDir $Asset
  $SumPath = Join-Path $TmpDir "SHA256SUMS.txt"
  Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ZipPath -UseBasicParsing
  Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumPath -UseBasicParsing
  $ExpLine = Get-Content $SumPath | Where-Object { $_ -match ("\b" + [regex]::Escape($Asset) + "$") } | Select-Object -First 1
  if (-not $ExpLine) { throw "Missing sha256 entry for $Asset" }
  $Expected = ($ExpLine.Trim() -split '\s+')[0].ToLowerInvariant()
  $Actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($Actual -ne $Expected) { throw "SHA-256 mismatch for $Asset" }
  $Zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
  try {
    foreach ($E in $Zip.Entries) {
      $Fn = $E.FullName.Replace('\', '/')
      if ($Fn.StartsWith("/") -or $Fn -match '^[A-Za-z]:' -or ($Fn -split '/' | Where-Object { $_ -eq '..' })) { throw "Unsafe archive path: $Fn" }
    }
  } finally { $Zip.Dispose() }
  $Stage = Join-Path $TmpDir "stage"
  [System.IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $Stage)
  New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
  Get-ChildItem -Path $BinDir -Filter "*.old" -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $_.IsReadOnly = $false; Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue }
  foreach ($Src in Get-ChildItem -Path $Stage -Recurse -File) {
    $Rel = $Src.FullName.Substring($Stage.Length).TrimStart('\', '/')
    $Dst = Join-Path $BinDir $Rel
    New-Item -ItemType Directory -Path (Split-Path -Parent $Dst) -Force | Out-Null
    if (Test-Path $Dst) { (Get-Item $Dst).IsReadOnly = $false }
    try { Copy-Item -Path $Src.FullName -Destination $Dst -Force }
    catch {
      $Old = "$Dst.old"
      if (Test-Path $Old) { (Get-Item $Old).IsReadOnly = $false; Remove-Item $Old -Force -ErrorAction SilentlyContinue }
      Move-Item -Path $Dst -Destination $Old -Force
      Copy-Item -Path $Src.FullName -Destination $Dst -Force
    }
    (Get-Item $Dst).IsReadOnly = $true
  }
  $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
  $Parts = if ($UserPath) { $UserPath -split ';' | Where-Object { $_ } } else { @() }
  if ($Parts -notcontains $BinDir) {
    [Environment]::SetEnvironmentVariable("Path", (($Parts + $BinDir) -join ';'), "User")
  }
  if (($env:Path -split ';') -notcontains $BinDir) { $env:Path = "$BinDir;$env:Path" }
  if ((-not $NoSetup) -and ($env:DELIVERY_GATE_NO_SETUP -ne "1")) {
    & (Join-Path $BinDir "delivery-gate.exe") setup
    if ($LASTEXITCODE -ne 0) { throw "delivery-gate setup failed with exit code $LASTEXITCODE" }
    Write-Output "Installed and configured delivery-gate in $BinDir."
  } else {
    Write-Output "Installed delivery-gate into $BinDir. Run: delivery-gate setup"
  }
} finally {
  Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
