<#
.SYNOPSIS
  Registers or removes WindowsSecuritySOC.exe as a background auto-start service/task.
.DESCRIPTION
  Uses NSSM if available (true Windows Service), otherwise creates a SYSTEM startup
  Scheduled Task so WindowsSecuritySOC runs headless on boot with DATA_DIR in ProgramData.
  Run this script in an elevated (Administrator) PowerShell window.
#>
param(
    [ValidateSet("Install", "Uninstall", "Status")]
    [string]$Action = "Install",
    [string]$ExePath = "",
    [string]$DataDir = "$env:ProgramData\WindowsSecuritySOC",
    [string]$ServiceName = "WindowsSecuritySOC"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
}
# Restrict DATA_DIR permissions to SYSTEM and Administrators (protects events.db, auth_secret, and .env).
& icacls $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

$nssm = Get-Command nssm -ErrorAction SilentlyContinue

if ($Action -eq "Status") {
    if ($nssm) { Get-Service -Name $ServiceName -ErrorAction SilentlyContinue | Format-List Name, Status, StartType }
    else { Get-ScheduledTask -TaskName $ServiceName -ErrorAction SilentlyContinue | Format-List TaskName, State }
    exit 0
}

if ($Action -eq "Uninstall") {
    if ($nssm) {
        & nssm stop $ServiceName 2>$null | Out-Null
        & nssm remove $ServiceName confirm
    } else {
        Unregister-ScheduledTask -TaskName $ServiceName -Confirm:$false -ErrorAction SilentlyContinue
    }
    Write-Host "Removed $ServiceName."
    exit 0
}

if (-not $ExePath) {
    $candidates = @(
        (Join-Path $PSScriptRoot "WindowsSecuritySOC.exe"),
        (Join-Path $PSScriptRoot "..\dist\WindowsSecuritySOC.exe")
    )
    $ExePath = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $ExePath -or -not (Test-Path $ExePath)) {
    throw "WindowsSecuritySOC.exe not found. Pass -ExePath <full path to WindowsSecuritySOC.exe>."
}
$resolvedExe = (Resolve-Path $ExePath).Path
if ($nssm) {
    & nssm install $ServiceName $resolvedExe
    & nssm set $ServiceName AppParameters "--headless"
    & nssm set $ServiceName AppDirectory $DataDir
    & nssm set $ServiceName AppEnvironmentExtra "DATA_DIR=$DataDir" "SOC_HEADLESS=1"
    & nssm set $ServiceName Start SERVICE_AUTO_START
    & nssm start $ServiceName
    Write-Host "Installed and started Windows Service '$ServiceName' via NSSM (DATA_DIR=$DataDir)."
} else {
    $act = New-ScheduledTaskAction -Execute $resolvedExe -Argument "--headless" -WorkingDirectory $DataDir
    $trg = New-ScheduledTaskTrigger -AtStartup
    $prn = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $ServiceName -Action $act -Trigger $trg -Principal $prn -Force | Out-Null
    Write-Host "Registered startup Scheduled Task '$ServiceName' (DATA_DIR=$DataDir)."
    Write-Host "Tip: Install NSSM (winget install NSSM.NSSM) for full Windows Service lifecycle management."
}
