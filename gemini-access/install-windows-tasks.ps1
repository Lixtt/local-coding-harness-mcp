<#
.SYNOPSIS
  Register silent per-user logon tasks for the MCP HTTP server and VPS relay.
.EXAMPLE
  .\gemini-access\install-windows-tasks.ps1
  .\gemini-access\install-windows-tasks.ps1 -Uninstall
#>
param(
    [switch]$Uninstall,
    [string]$ServerTask = 'LocalCodingHarnessGeminiServer',
    [string]$RelayTask = 'LocalCodingHarnessGeminiVpsRelay'
)

$ErrorActionPreference = 'Stop'
$RunDir = $PSScriptRoot
$ProjectRoot = Split-Path -Parent $RunDir

if ($Uninstall) {
    foreach ($Name in @($ServerTask, $RelayTask)) {
        Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction SilentlyContinue
    }
    Write-Host 'Removed MCP server and relay tasks. (Other tasks are not touched.)'
    Write-Host 'If tasks are still running, run .\gemini-access\gateway.ps1 -Action Stop first or sign out.'
    exit 0
}

$Pythonw = Join-Path $ProjectRoot '.venv\Scripts\pythonw.exe'
$ServerRunner = Join-Path $RunDir 'server_runner.py'
$RelayRunner = Join-Path $RunDir 'relay_runner.py'
if (-not (Test-Path -LiteralPath $Pythonw)) { throw "Missing $Pythonw. Create the venv with: uv sync --no-install-project --python 3.12" }
if (-not (Test-Path -LiteralPath $ServerRunner)) { throw "Missing $ServerRunner" }
if (-not (Test-Path -LiteralPath $RelayRunner)) { throw "Missing $RelayRunner" }
if (-not (Test-Path -LiteralPath (Join-Path $ProjectRoot '.env'))) {
    throw 'Missing .env. Run: .venv\Scripts\python.exe gemini-access\bootstrap.py --workspace D:\path\to\project'
}
if (-not (Test-Path -LiteralPath (Join-Path $RunDir 'relay.json'))) {
    Write-Host 'Note: gemini-access\relay.json is absent; the server task will still work, but the VPS relay task will log a fatal configuration error.' -ForegroundColor Yellow
}

$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -DontStopOnIdleEnd -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -StartWhenAvailable -Hidden

$ServerAction = New-ScheduledTaskAction -Execute $Pythonw -Argument "-X utf8 `"$ServerRunner`"" -WorkingDirectory $RunDir
$RelayAction = New-ScheduledTaskAction -Execute $Pythonw -Argument "-X utf8 `"$RelayRunner`"" -WorkingDirectory $RunDir
Register-ScheduledTask -TaskName $ServerTask -Action $ServerAction -Trigger $Trigger -Settings $Settings -Force | Out-Null
Register-ScheduledTask -TaskName $RelayTask -Action $RelayAction -Trigger $Trigger -Settings $Settings -Force | Out-Null
Write-Host "Registered windowless tasks '$ServerTask' and '$RelayTask'."
Write-Host 'Start them with: .\gemini-access\gateway.ps1 -Action Restart'
