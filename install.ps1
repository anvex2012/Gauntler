# Created by anvex2012
# Installs the latest version of Gauntler for Windows (desktop app + "gauntler" command for PowerShell
# and the Command Prompt) with a single command, typed in PowerShell:
#
#   irm https://raw.githubusercontent.com/anvex2012/Gauntler/main/install.ps1 | iex
#
# No administrator rights: the app goes in %LOCALAPPDATA%\Gauntler\app, the command in
# %LOCALAPPDATA%\Gauntler\bin (added to the user PATH). Node.js is not needed.
# Optional variables: $env:GAUNTLER_DEST (installation folder), $env:GAUNTLER_NO_OPEN = 1 (do not open the app).
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # Invoke-WebRequest is much faster without the progress bar
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = 'anvex2012/Gauntler'
$Api = "https://api.github.com/repos/$Repo/releases/latest"

function Say($m) { Write-Host "> $m" -ForegroundColor Cyan }
function Ok($m) { Write-Host "OK $m" -ForegroundColor Green }
function Fail($m) { Write-Host "X $m" -ForegroundColor Red; throw $m }

& {
  if (-not [Environment]::Is64BitOperatingSystem) { Fail 'Gauntler for Windows needs 64-bit Windows 10 or 11.' }

  Say 'Looking for the latest version of Gauntler...'
  try { $rel = Invoke-RestMethod -UseBasicParsing -Headers @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'gauntler-install' } $Api }
  catch { Fail 'Unable to reach GitHub.' }
  $asset = $rel.assets | Where-Object { $_.name -match 'Windows-x64\.zip$' } | Select-Object -First 1
  $sums = $rel.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1
  if (-not $asset) { Fail 'Package not found in the latest release.' }
  # The fingerprint is mandatory: without it nothing is installed
  if (-not $sums) { Fail 'SHA256SUMS.txt not found in the release: nothing installed.' }

  $tmp = Join-Path ([IO.Path]::GetTempPath()) ('gauntler-' + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $tmp | Out-Null
  try {
    $zip = Join-Path $tmp $asset.name
    Say "Downloading $($asset.name)..."
    try { Invoke-WebRequest -UseBasicParsing -Headers @{ 'User-Agent' = 'gauntler-install' } -Uri $asset.browser_download_url -OutFile $zip }
    catch { Fail 'Download failed.' }
    try { $list = (Invoke-WebRequest -UseBasicParsing -Headers @{ 'User-Agent' = 'gauntler-install' } -Uri $sums.browser_download_url).Content }
    catch { Fail 'Unable to download SHA256SUMS.txt: nothing installed.' }
    if ($list -is [byte[]]) { $list = [Text.Encoding]::UTF8.GetString($list) }
    $line = ($list -split "`r?`n") | Where-Object { $_ -match ('\s' + [Regex]::Escape($asset.name) + '$') } | Select-Object -First 1
    if (-not $line) { Fail "$($asset.name) is not listed in SHA256SUMS.txt: nothing installed." }
    $expected = ($line -split '\s+')[0].ToLower()
    $actual = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash.ToLower()
    if ($expected -ne $actual) { Fail 'SHA-256 fingerprint does not match: damaged or altered file, nothing installed.' }
    Ok "File verified (SHA-256 $actual)"

    $dest = if ($env:GAUNTLER_DEST) { $env:GAUNTLER_DEST } else { Join-Path $env:LOCALAPPDATA 'Gauntler\app' }
    Say "Installing Gauntler in $dest..."
    $x = Join-Path $tmp 'x'
    Expand-Archive -Path $zip -DestinationPath $x -Force
    $src = Get-ChildItem -Path $x -Directory | Select-Object -First 1
    if (-not $src -or -not (Test-Path (Join-Path $src.FullName 'Gauntler.exe'))) { Fail 'Invalid archive.' }
    Get-Process -Name Gauntler -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($dest, [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -ErrorAction SilentlyContinue
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    New-Item -ItemType Directory -Path (Split-Path $dest -Parent) -Force | Out-Null
    Move-Item -Path $src.FullName -Destination $dest
    # Downloaded files carry the "from the Internet" mark: removed, so Windows does not block the app
    Get-ChildItem -Path $dest -Recurse -File | Unblock-File -ErrorAction SilentlyContinue
    Ok "Gauntler installed: $dest"

    # Start menu entry
    $exe = Join-Path $dest 'Gauntler.exe'
    try {
      $lnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'Gauntler.lnk'
      $sc = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
      $sc.TargetPath = $exe; $sc.WorkingDirectory = $dest; $sc.Description = 'Gauntler - file security analysis'
      $sc.Save()
      Ok 'Start menu entry created'
    } catch { Write-Host '  (Start menu entry not created)' }

    # "gauntler" command: %LOCALAPPDATA%\Gauntler\bin\gauntler.cmd + user PATH (ClamAV is installed later, on first use)
    $env:ELECTRON_RUN_AS_NODE = '1'
    try { & $exe (Join-Path $dest 'resources\app\cli\gauntler.js') install-command --skip-components | Out-Host }
    finally { Remove-Item Env:\ELECTRON_RUN_AS_NODE -ErrorAction SilentlyContinue }
    if ($LASTEXITCODE -ne 0) { Fail 'The "gauntler" command was not installed.' }
    # Also usable in this window right away
    $bin = Join-Path $env:LOCALAPPDATA 'Gauntler\bin'
    if (-not (($env:Path -split ';') -contains $bin)) { $env:Path = "$env:Path;$bin" }

    if (-not $env:GAUNTLER_NO_OPEN) {
      Start-Process -FilePath $exe
      Ok 'App opened: on first launch it installs ClamAV (antivirus signatures) by itself.'
    }
  } finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  }

  Write-Host ''
  Ok 'Done. Type "gauntler" here, or in any new PowerShell / Command Prompt window.'
}
