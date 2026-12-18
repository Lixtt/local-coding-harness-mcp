<#
.SYNOPSIS
  Compatibility wrapper for registering Windows Scheduled Tasks for Local Coding Harness MCP.
  Delegates to `remote-access\install-windows-tasks.ps1` (windowless `pythonw.exe` Server + Relay tasks)
  while preserving persistent `.env` configuration.
.EXAMPLE
  .\scripts\install_windows_task.ps1 -Workspace "D:\Projects\my-repo" -Port 8765
  .\scripts\install_windows_task.ps1 -Uninstall
#>
param(
    [string]$Workspace = '',
    [int]$Port = 0,
    [string]$NodeName = '',
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$RemoteAccessDir = Join-Path $RepoRoot 'remote-access'
$InstallTasksScript = Join-Path $RemoteAccessDir 'install-windows-tasks.ps1'

if ($Uninstall) {
    & $InstallTasksScript -Uninstall
    Unregister-ScheduledTask -TaskName 'LocalCodingHarnessMCP' -Confirm:$false -ErrorAction SilentlyContinue
    exit 0
}

$VenvPy = Join-Path $RepoRoot '.venv\Scripts\python.exe'
$PyExe = if (Test-Path -LiteralPath $VenvPy) { $VenvPy } else { 'python' }
$EnvFile = Join-Path $RepoRoot '.env'

if (-not (Test-Path -LiteralPath $EnvFile)) {
    $InitWs = if ($Workspace) { $Workspace } else { (Get-Location).Path }
    $InitPort = if ($Port -gt 0) { $Port } else { 8765 }
    $BootArgs = @((Join-Path $RemoteAccessDir 'bootstrap.py'), '--workspace', $InitWs, '--port', [string]$InitPort)
    if ($NodeName) { $BootArgs += @('--node-name', $NodeName) }
    & $PyExe @BootArgs
} elseif ($Workspace -or ($Port -gt 0) -or $NodeName) {
    $CfgArgs = @((Join-Path $RemoteAccessDir 'harness_ctl.py'), 'configure')
    if ($Workspace) { $CfgArgs += @('--workspace', $Workspace) }
    if ($Port -gt 0) { $CfgArgs += @('--port', [string]$Port) }
    if ($NodeName) { $CfgArgs += @('--node-name', $NodeName) }
    & $PyExe @CfgArgs
}

& $InstallTasksScript
