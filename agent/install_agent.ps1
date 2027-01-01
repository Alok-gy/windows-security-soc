<#
.SYNOPSIS
    One-command installer & launcher for the Sentinel Endpoint Agent on a remote Windows PC.
.EXAMPLE
    .\install_agent.ps1 -ServerUrl "http://192.168.0.103:8000" -SharedKey "change-this-to-a-strong-secret" -AgentId "remote-pc-01"
#>
param(
    [string]$ServerUrl = "http://192.168.0.103:8000",

    [string]$SharedKey = "sentinel-agent-dev-key",

    [string]$AgentId = ("agent-" + $env:COMPUTERNAME.ToLower()),

    [ValidateSet("auto_quarantine", "auto_delete", "ask_approval")]
    [string]$Mode = "ask_approval"
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallRoot = Join-Path $env:LOCALAPPDATA "SentinelAgent"
$AgentDst = Join-Path $InstallRoot "agent"

Write-Host "=== Sentinel Endpoint Agent Installer ===" -ForegroundColor Cyan

# 1. Verify Python is installed
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: Python 3 is not installed or not in PATH." -ForegroundColor Red
    Write-Host "Install Python 3.10+ from https://www.python.org/downloads/ (check 'Add python.exe to PATH')."
    exit 1
}
$pyVer = python --version
Write-Host "[1/4] Found $pyVer" -ForegroundColor Green

# 2. Copy agent package to %LOCALAPPDATA%\SentinelAgent\agent
New-Item -ItemType Directory -Force -Path $InstallRoot | Out-Null
if (Test-Path $AgentDst) { Remove-Item -Recurse -Force $AgentDst }
Copy-Item -Recurse -Force -Path $ScriptDir -Destination $AgentDst
Write-Host "[2/4] Installed agent files to $AgentDst" -ForegroundColor Green

# 3. Install Python dependencies (use venv inside InstallRoot)
$VenvDir = Join-Path $InstallRoot ".venv"
if (-not (Test-Path (Join-Path $VenvDir "Scripts\python.exe"))) {
    python -m venv $VenvDir
}
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
$ReqFile = Join-Path $AgentDst "requirements-agent.txt"
& $VenvPy -m pip install --upgrade pip --quiet
& $VenvPy -m pip install -r $ReqFile
Write-Host "[3/4] Installed dependencies into $VenvDir" -ForegroundColor Green

# 4. Save launch config & start script
$CleanServer = $ServerUrl.TrimEnd("/")
$EnvFile = Join-Path $InstallRoot ".env"
@"
SIEM_SERVER_URL=$CleanServer
AGENT_SHARED_KEY=$SharedKey
AGENT_ID=$AgentId
AGENT_AUTO_MODE=$Mode
"@ | Set-Content -Path $EnvFile -Encoding ASCII
$StartBat = Join-Path $InstallRoot "Start_Sentinel_Agent.bat"
@"
@echo off
cd /d "$InstallRoot"
set AGENT_SHARED_KEY=$SharedKey
"$VenvPy" -m agent --server "$CleanServer" --agent-id "$AgentId" --mode $Mode
pause
"@ | Set-Content -Path $StartBat -Encoding ASCII

# Test connectivity
Write-Host "[4/4] Testing connection to $CleanServer ..." -ForegroundColor Cyan
try {
    $resp = Invoke-RestMethod -Uri "$CleanServer/api/auth/status" -TimeoutSec 5
    Write-Host "      Connected OK! (auth_enabled=$($resp.auth_enabled))" -ForegroundColor Green
} catch {
    Write-Host "      WARNING: Could not reach $CleanServer yet: $($_.Exception.Message)" -ForegroundColor Yellow
    Write-Host "      Check SIEM server is running with --host 0.0.0.0 and port 8000 is allowed in Firewall." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Installation complete!" -ForegroundColor Green
Write-Host "Start anytime with: $StartBat" -ForegroundColor Cyan
Write-Host "Starting agent now..." -ForegroundColor Cyan
$env:AGENT_SHARED_KEY = $SharedKey
Set-Location $InstallRoot
& $VenvPy -m agent --server $CleanServer --agent-id $AgentId --mode $Mode
