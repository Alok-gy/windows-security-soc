<#
.SYNOPSIS
    Installs SentinelAgentService.exe (Version 2) permanently as a boot-time Windows Scheduled Task
    running silently as SYSTEM with Highest Privileges until explicitly uninstalled.
.EXAMPLE
    .\install_persistent_agent.ps1 -ServerUrl "http://ALOK:8000" -SharedKey "change-this-to-a-strong-secret"
#>
param(
    [string]$ServerUrl = "http://ALOK:8000",
    [string]$SharedKey = "change-this-to-a-strong-secret",
    [string]$AgentId = ("svc-" + $env:COMPUTERNAME.ToLower()),
    [ValidateSet("auto_quarantine", "auto_delete", "ask_approval")]
    [string]$Mode = "ask_approval"
)

$ErrorActionPreference = "Stop"

# Require Administrator
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "ERROR: Run PowerShell as Administrator to install the persistent service." -ForegroundColor Red
    exit 1
}

$TaskName = "SentinelAgentService"
$InstallDir = "C:\Program Files\SentinelAgentService"
$DataDir = "C:\ProgramData\SentinelAgentService"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ExeSrc = Join-Path $ScriptDir "SentinelAgentService.exe"
if (-not (Test-Path $ExeSrc)) {
    $ExeSrc = Join-Path (Split-Path -Parent $ScriptDir) "dist\SentinelAgentService.exe"
}
if (-not (Test-Path $ExeSrc)) {
    Write-Host "ERROR: SentinelAgentService.exe not found next to this script." -ForegroundColor Red
    exit 1
}

Write-Host "=== Installing Sentinel Persistent Endpoint Agent (Version 2) ===" -ForegroundColor Cyan

# Stop previous instance if upgrading
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Get-Process -Name "SentinelAgentService" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

# Install executable & persistent config
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
$ExeDst = Join-Path $InstallDir "SentinelAgentService.exe"
Copy-Item -Force -Path $ExeSrc -Destination $ExeDst
Copy-Item -Force -Path (Join-Path $ScriptDir "uninstall_persistent_agent.ps1") -Destination (Join-Path $InstallDir "uninstall_persistent_agent.ps1") -ErrorAction SilentlyContinue

$CfgPath = Join-Path $DataDir "agent_config.env"
@"
# Sentinel Persistent Endpoint Agent (Version 2) Configuration
SIEM_SERVER_URL=$($ServerUrl.TrimEnd("/"))
AGENT_SHARED_KEY=$SharedKey
AGENT_ID=$AgentId
AGENT_AUTO_MODE=$Mode
AGENT_HEARTBEAT_INTERVAL=10
AGENT_AUTO_DISCOVER=true
"@ | Set-Content -Path $CfgPath -Encoding ASCII

# Restrict ProgramData config permissions to SYSTEM and Administrators
icacls $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

# Register permanent boot-time Scheduled Task running silently as SYSTEM with auto-restart
$Action = New-ScheduledTaskAction -Execute $ExeDst -WorkingDirectory $InstallDir
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description "Sentinel AI SIEM Persistent Endpoint Agent (auto-starts at boot, runs until uninstalled)" -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Start-Sleep -Seconds 2
$proc = Get-Process -Name "SentinelAgentService" -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "Installed successfully!" -ForegroundColor Green
Write-Host "  Scheduled Task : $TaskName (At Startup, SYSTEM, Highest Privileges, Auto-Restart)"
Write-Host "  Executable     : $ExeDst"
Write-Host "  Config file    : $CfgPath"
Write-Host "  Log file       : $(Join-Path $DataDir 'sentinel_agent.log')"
Write-Host "  Running PID    : $(if ($proc) { $proc.Id } else { 'starting...' })"
Write-Host "  Uninstall      : Run uninstall_persistent_agent.ps1 as Administrator"
