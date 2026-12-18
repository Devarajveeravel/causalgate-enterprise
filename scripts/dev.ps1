<#
.SYNOPSIS
  Windows quick start for CausalGate Enterprise: pinned venv, dashboard build, synthetic seed, API on
  http://127.0.0.1:8000. Mirrors scripts/dev.sh. Safe to re-run.
.DESCRIPTION
  Requires Python 3.12+ (python.org installer or `winget install Python.Python.3.12`) and, for the dashboard,
  Node.js 22+ (`winget install OpenJS.NodeJS.LTS`). Works in Windows PowerShell 5.1 and PowerShell 7.
  If script execution is blocked: Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
  Status: exercised by the CI job "windows-dev-script" (windows-latest, PowerShell 7 and Windows PowerShell 5.1)
  with -Check; not run on a Windows host during local verification.
.EXAMPLE
  .\scripts\dev.ps1
  .\scripts\dev.ps1 -SkipFrontend -Port 8080
  .\scripts\dev.ps1 -SkipFrontend -Check      # CI: start, probe /health and /ready, stop
#>
[CmdletBinding()]
param(
  [switch]$SkipFrontend,
  [switch]$Check,
  [int]$Port = 8000
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

function Invoke-Checked([string]$Exe, [string[]]$Arguments) {
  & $Exe @Arguments
  if ($LASTEXITCODE -ne 0) { throw "command failed ($LASTEXITCODE): $Exe $($Arguments -join ' ')" }
}

# Windows PowerShell 5.1 has no $IsWindows; PowerShell 7 runs on Windows, Linux and macOS.
$onWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or $IsWindows

# Locate Python 3.12+ (the py launcher first, then python on PATH).
$python = $null; $pyArgs = @()
if ($onWindows -and (Get-Command py -ErrorAction SilentlyContinue)) { $python = 'py'; $pyArgs = @('-3.12') }
elseif (-not $onWindows -and (Get-Command python3 -ErrorAction SilentlyContinue)) { $python = 'python3' }
elseif (Get-Command python -ErrorAction SilentlyContinue) { $python = 'python' }
else { throw 'Python 3.12+ was not found. Install it from python.org or with: winget install Python.Python.3.12' }
Invoke-Checked $python ($pyArgs + @('-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'))

$venvBin = if ($onWindows) { Join-Path '.venv' 'Scripts' } else { Join-Path '.venv' 'bin' }
$venvPy = if ($onWindows) { Join-Path $venvBin 'python.exe' } else { Join-Path $venvBin 'python' }
if (-not (Test-Path $venvPy)) { Invoke-Checked $python ($pyArgs + @('-m', 'venv', '.venv')) }
Invoke-Checked $venvPy @('-m', 'pip', 'install', '-q', '--upgrade', 'pip')
Invoke-Checked $venvPy @('-m', 'pip', 'install', '-q', '-c', 'requirements.lock', '-e', '.[dev]')

if (-not $SkipFrontend) {
  if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw 'Node.js 22+ with npm is required for the dashboard (or run with -SkipFrontend).'
  }
  Push-Location web
  try {
    if (-not (Test-Path 'node_modules')) { Invoke-Checked 'npm' @('ci', '--no-audit', '--no-fund') }
    Invoke-Checked 'npm' @('run', 'build')
  } finally { Pop-Location }
}

if (-not $env:CG_ENV) { $env:CG_ENV = 'development' }
if (-not $env:CG_DATA_DIR) { $env:CG_DATA_DIR = Join-Path '.' 'data' }
if (-not $env:CG_WEB_DIST) { $env:CG_WEB_DIST = Join-Path 'web' 'dist' }
$cli = if ($onWindows) { Join-Path $venvBin 'causalgate.exe' } else { Join-Path $venvBin 'causalgate' }
Invoke-Checked $cli @('init')
if ($Check) {
  # Non-interactive verification: start the server, probe health and readiness, stop it, fail on any error.
  $proc = Start-Process -FilePath $cli -ArgumentList @('serve', '--host', '127.0.0.1', '--port', "$Port") -PassThru -NoNewWindow
  try {
    $ok = $false
    for ($i = 0; $i -lt 60; $i++) {
      Start-Sleep -Seconds 1
      try {
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 2
        if ($h.status -eq 'ok') { $ok = $true; break }
      } catch { }
    }
    if (-not $ok) { throw "server did not become healthy on port $Port" }
    $r = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/ready" -TimeoutSec 5
    if ($r.status -ne 'ready') { throw "server not ready: $($r | ConvertTo-Json -Depth 5)" }
    Write-Host "dev.ps1 check passed: healthy and ready on port $Port"
  } finally {
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
  }
  exit 0
}
Write-Host "CausalGate on http://127.0.0.1:$Port  (Ctrl+C to stop)"
& $cli serve --host 127.0.0.1 --port $Port
