<#
.SYNOPSIS
  Read-only prerequisite and configuration check for Windows (PowerShell 5.1 or 7). Installs and changes nothing.

.DESCRIPTION
  Reports what is installed and what is missing, with the exact command to install each missing tool, then - if the
  project's virtual environment exists - runs `causalgate preflight` for the chosen deployment profile.
  Exit code 0: required tools present (and no preflight FAIL). Exit code 1: something required is missing or a
  preflight check failed.

  Not executed on a Windows host during release verification (no Windows/PowerShell available there); the Linux
  twin scripts/preflight.sh performs the same checks and was run.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\preflight.ps1
  powershell -ExecutionPolicy Bypass -File .\scripts\preflight.ps1 -Profile public-demo
#>
param(
  [ValidateSet('none', 'static', 'public-demo', 'private-operator')]
  [string]$Profile = 'none',
  [int]$Port = 8000
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$missing = 0

function Report([string]$Status, [string]$Name, [string]$Detail, [string]$Fix = '') {
  Write-Host ('{0,-5} {1,-14} {2}' -f $Status, $Name, $Detail)
  if ($Fix) { Write-Host ('{0,-20} install: {1}' -f '', $Fix) }
}

function Get-VersionOf([string]$Exe, [string[]]$Arguments) {
  try { return (& $Exe @Arguments 2>&1 | Out-String).Trim() } catch { return $null }
}

Report 'INFO' 'PowerShell' $PSVersionTable.PSVersion.ToString()

# Python 3.12+ (py launcher first, then python on PATH)
$py = $null; $pyArgs = @()
if (Get-Command py -ErrorAction SilentlyContinue) { $py = 'py'; $pyArgs = @('-3.12') }
elseif (Get-Command python -ErrorAction SilentlyContinue) { $py = 'python' }
$pyOk = $false
if ($py) {
  $v = Get-VersionOf $py ($pyArgs + @('-c', 'import sys; print("%d.%d.%d" % sys.version_info[:3])'))
  if ($v -match '^(\d+)\.(\d+)') { $pyOk = ([int]$Matches[1] -gt 3) -or ([int]$Matches[1] -eq 3 -and [int]$Matches[2] -ge 12) }
}
if ($pyOk) { Report 'OK' 'Python' $v }
else { $missing++; Report 'MISS' 'Python' 'Python 3.12+ not found (needed for the API)' 'winget install Python.Python.3.12' }

# Node.js 22+ and npm (only for building the dashboard)
$node = Get-VersionOf 'node' @('--version')
if ($node -match '^v(\d+)\.' -and [int]$Matches[1] -ge 22) { Report 'OK' 'Node.js' $node }
else { $missing++; Report 'MISS' 'Node.js' "Node.js 22+ not found (found: $node)" 'winget install OpenJS.NodeJS.LTS' }
if (Get-Command npm -ErrorAction SilentlyContinue) { Report 'OK' 'npm' (Get-VersionOf 'npm' @('--version')) }
else { $missing++; Report 'MISS' 'npm' 'npm not found (comes with Node.js)' 'winget install OpenJS.NodeJS.LTS' }

# Git (to publish the repository)
if (Get-Command git -ErrorAction SilentlyContinue) { Report 'OK' 'Git' (Get-VersionOf 'git' @('--version')) }
else { $missing++; Report 'MISS' 'Git' 'git not found (needed to push to GitHub)' 'winget install Git.Git' }

# Docker (optional: only for the container profile and local image builds)
if (Get-Command docker -ErrorAction SilentlyContinue) { Report 'OK' 'Docker' (Get-VersionOf 'docker' @('--version')) }
else { Report 'SKIP' 'Docker' 'not found (optional: Render builds the image for you)' 'winget install Docker.DockerDesktop' }

# Port for the local API
$busy = $false
try { $busy = [bool](Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) } catch { }
if ($busy) { Report 'WARN' 'Port' "port $Port is in use; start with: .\scripts\dev.ps1 -Port 8010" }
else { Report 'OK' 'Port' "port $Port is free" }

# Deployment profile check (reads CG_* environment variables; deploys nothing)
$cli = Join-Path '.venv' 'Scripts\causalgate.exe'
$preflightFailed = $false
if ($Profile -ne 'none') {
  if (Test-Path $cli) {
    & $cli preflight --profile $Profile
    if ($LASTEXITCODE -ne 0) { $preflightFailed = $true }
  } else {
    Report 'SKIP' 'preflight' 'no .venv yet - run .\scripts\dev.ps1 once, then re-run this script with -Profile'
  }
}

if ($missing -gt 0 -or $preflightFailed) {
  Write-Host "RESULT: NOT READY ($missing missing prerequisite(s)$(if ($preflightFailed) { ', preflight failed' }))"
  exit 1
}
Write-Host 'RESULT: READY'
exit 0
