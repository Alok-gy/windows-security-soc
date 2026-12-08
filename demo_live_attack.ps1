# ==============================================================================
# Windows Security SOC - Harmless Live Collector Attack Demo Script
# ==============================================================================
# Purpose : Safely generate real Windows Event Log entries on localhost so the
#           Live Collector (polling System & Application logs every 10s) picks
#           them up, normalizes them, and scores them with Isolation Forest ML.
# Usage   : powershell -ExecutionPolicy Bypass -File .\demo_live_attack.ps1
# ==============================================================================

$ErrorActionPreference = "Continue"
$Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Windows Security SOC - Live Collector Demo ($Timestamp)" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Prerequisite: Click 'Live Collector' in the dashboard header" -ForegroundColor Yellow
Write-Host "              so it shows 'Collector On' (green)." -ForegroundColor Yellow
Write-Host ""

# Step 1: Harmless PowerShell execution
Write-Host "[1/4] Simulating PowerShell Execution..." -ForegroundColor Green
Write-Host "      -> Command: powershell -NoProfile -Command ""Write-Host 'SOC Demo'""" -ForegroundColor DarkGray
powershell -NoProfile -Command "Write-Host '      -> PowerShell process executed cleanly.'"

# Step 2: Simulated suspicious PowerShell / script activity in Application log
Write-Host "[2/4] Writing Warning Event (ID 901) to Windows Application Log..." -ForegroundColor Green
Write-Host "      -> Description: Suspicious encoded PowerShell script activity" -ForegroundColor DarkGray
eventcreate /T WARNING /ID 901 /L APPLICATION /D "SOC Demo: Simulated suspicious PowerShell script activity detected on workstation (user=demo_user ip=185.220.101.40)" | Out-Null

# Step 3: Simulated brute-force / malicious IP activity in Application log
Write-Host "[3/4] Writing Error Event (ID 902) to Windows Application Log..." -ForegroundColor Green
Write-Host "      -> Description: Multiple failed login attempts from 185.220.101.40" -ForegroundColor DarkGray
eventcreate /T ERROR /ID 902 /L APPLICATION /D "SOC Demo: Simulated multiple failed login attempts from malicious IP 185.220.101.40 (user=demo_user)" | Out-Null

# Step 4: Simulated sensitive file access / exfiltration attempt
Write-Host "[4/4] Writing Warning Event (ID 903) to Windows Application Log..." -ForegroundColor Green
Write-Host "      -> Description: Unusual access to sensitive credentials file" -ForegroundColor DarkGray
eventcreate /T WARNING /ID 903 /L APPLICATION /D "SOC Demo: Simulated unusual access to C:\Users\Public\secrets_backup.kdbx (user=demo_user ip=185.220.101.40)" | Out-Null

Write-Host ""
Write-Host "------------------------------------------------------------" -ForegroundColor Cyan
Write-Host "All 4 demo triggers completed at $(Get-Date -Format 'HH:mm:ss')." -ForegroundColor Cyan
Write-Host "Next steps in the SOC Dashboard (http://127.0.0.1:8000):" -ForegroundColor White
Write-Host "  1. Wait ~10 seconds for the next Live Collector poll cycle." -ForegroundColor Gray
Write-Host "  2. Click 'Refresh' in the top-right header." -ForegroundColor Gray
Write-Host "  3. Open 'Event Logs' to see the new Application events." -ForegroundColor Gray
Write-Host "  4. Open 'AI & ML' to view Isolation Forest anomaly scores." -ForegroundColor Gray
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
