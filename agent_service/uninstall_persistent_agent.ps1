<#
.SYNOPSIS
    Stops and removes SentinelAgentService (Version 2) completely.
#>
param(
    [switch]$PurgeData
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "ERROR: Run PowerShell as Administrator to uninstall the persistent service." -ForegroundColor Red
    exit 1
}

$TaskName = "SentinelAgentService"
$InstallDir = "C:\Program Files\SentinelAgentService"
$DataDir = "C:\ProgramData\SentinelAgentService"

Write-Host "=== Uninstalling Sentinel Persistent Endpoint Agent (Version 2) ===" -ForegroundColor Cyan

Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Get-Process -Name "SentinelAgentService" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force -Path $InstallDir -ErrorAction SilentlyContinue
}
if ($PurgeData -and (Test-Path $DataDir)) {
    Remove-Item -Recurse -Force -Path $DataDir -ErrorAction SilentlyContinue
    Write-Host "Removed data & logs: $DataDir" -ForegroundColor Yellow
} else {
    Write-Host "Kept logs/quarantine in: $DataDir (use -PurgeData to delete)" -ForegroundColor Gray
}

Write-Host "SentinelAgentService uninstalled cleanly." -ForegroundColor Green
