<#
.SYNOPSIS
  Windows quick start for CausalGate Enterprise: pinned venv, dashboard build, synthetic seed, API on
  http://127.0.0.1:8000. Mirrors scripts/dev.sh. Safe to re-run.
.DESCRIPTION
  Requires Python 3.12+ (python.org installer or `winget install Python.Python.3.12`) and, for the dashboard,
  Node.js 22+ (`winget install OpenJS.NodeJS.LTS`). Works in Windows PowerShell 5.1 and PowerShell 7.
  If script execution is blocked: Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
  Status: written for Windows; NOT executed in this repository's verification (no Windows host was available).
.EXAMPLE
  .\scripts\dev.ps1
  .\scripts\dev.ps1 -SkipFrontend -Port 8080
#>
[CmdletBinding()]
param(
  [switch]$SkipFrontend,
  [int]$Port = 8000
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

function Invoke-Checked([string]$Exe, [string[]]$Arguments) {
  & $Exe @Arguments
  if ($LASTEXITCODE -ne 0) { throw "command failed ($LASTEXITCODE): $Exe $($Arguments -join ' ')" }
}

# Locate Python 3.12+ (the py launcher first, then python on PATH).
$python = $null; $pyArgs = @()
if (Get-Command py -ErrorAction SilentlyContinue) { $python = 'py'; $pyArgs = @('-3.12') }
elseif (Get-Command python -ErrorAction SilentlyContinue) { $python = 'python' }
else { throw 'Python 3.12+ was not found. Install it from python.org or with: winget install Python.Python.3.12' }
Invoke-Checked $python ($pyArgs + @('-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'))

$venvPy = Join-Path '.venv' 'Scripts\python.exe'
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
if (-not $env:CG_DATA_DIR) { $env:CG_DATA_DIR = '.\data' }
if (-not $env:CG_WEB_DIST) { $env:CG_WEB_DIST = 'web\dist' }
$cli = Join-Path '.venv' 'Scripts\causalgate.exe'
Invoke-Checked $cli @('init')
Write-Host "CausalGate on http://127.0.0.1:$Port  (Ctrl+C to stop)"
& $cli serve --host 127.0.0.1 --port $Port
