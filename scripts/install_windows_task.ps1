<#
.SYNOPSIS
  Install or Remove a Per-User Windows Scheduled Task for Local Coding Harness MCP (No Admin Required)
.EXAMPLE
  .\scripts\install_windows_task.ps1 -Workspace "D:\Projects\my-repo" -Port 8765
  .\scripts\install_windows_task.ps1 -Uninstall
#>
param(
    [string]$Workspace = (Get-Location).Path,
    [int]$Port = 8765,
    [string]$TaskName = "LocalCodingHarnessMCP",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "[Windows Task] Removed scheduled task '$TaskName'." -ForegroundColor Yellow
    exit 0
}

$StartScript = Join-Path $PSScriptRoot "start_harness.ps1"
$PwshExe = if (Get-Command pwsh -ErrorAction SilentlyContinue) { (Get-Command pwsh).Source } else { "powershell.exe" }

$Action = New-ScheduledTaskAction `
    -Execute $PwshExe `
    -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$StartScript`" -Workspace `"$Workspace`" -Port $Port"

$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host "[Windows Task] Installed and started '$TaskName' on port $Port for workspace '$Workspace'." -ForegroundColor Green
Write-Host "To stop/remove: .\scripts\install_windows_task.ps1 -Uninstall"
